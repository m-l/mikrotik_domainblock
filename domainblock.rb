#!/usr/bin/env ruby
# frozen_string_literal: true

# domainblock.rb
#
# Reads new inbound source IPs queued by the router into the "domainblock-check"
# address-list, does a reverse-DNS (PTR) lookup on each, matches the hostname
# against patterns in domainblock-patterns.txt, and writes matches into the
# "domainblock-banned" address-list on the router via the RouterOS API.
#
# The router does the actual dropping (see the firewall rules in README).
# This script only decides *which* IPs belong in the banned list.
#
# NO external gems required — uses only Ruby stdlib. Config and patterns are
# read from the same directory as this script (override with env vars).

require "socket"
require "resolv"
require "yaml"
require "logger"
require "ipaddr"
require "set"
require "openssl"
require "timeout"
require "optparse"

# Flush logs immediately. Under systemd, stdout/stderr are pipes (block-buffered
# by default), so without this the tail of each run — watched-ports and
# ban-cache lines — is written but not flushed before a Type=oneshot process
# exits, making a working run look like it stopped after "Run complete".
$stdout.sync = true
$stderr.sync = true

# ============================================================================
# CLI options — everything else about this script is driven by config.yml and
# env vars (DOMAINBLOCK_DEBUG, DOMAINBLOCK_DRYRUN, ...), matching the rest of
# the project's conventions. --examine is the one thing that's inherently a
# one-off command with an argument, so it gets an actual CLI flag instead.
# ============================================================================
OPTIONS = { yes: false }
OptionParser.new do |opts|
  opts.banner = "Usage: domainblock.rb [--examine ADDRESS [--yes]]\n" \
                "With no options, runs the normal check-list -> ban pass."
  opts.on("--examine ADDRESS", "Look up one IP against the current patterns " \
          "(PTR + ASN if enabled), show the verdict, and offer to ban it if it matches.") do |addr|
    OPTIONS[:examine] = addr
  end
  opts.on("-y", "--yes", "With --examine: ban without the interactive confirmation prompt.") do
    OPTIONS[:yes] = true
  end
end.parse!

# ============================================================================
# Minimal RouterOS API client (pure stdlib)
# The RouterOS API is a stream of "sentences"; each sentence is a list of
# "words"; each word is length-prefixed. See help.mikrotik.com API docs.
# ============================================================================
class RouterOS
  class Error < StandardError; end

  def initialize(host:, user:, pass:, port: 8728, tls: false)
    raw = TCPSocket.new(host, port)
    raw.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
    if tls
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE   # LAN, self-signed router cert
      @sock = OpenSSL::SSL::SSLSocket.new(raw, ctx)
      @sock.sync_close = true
      @sock.connect
    else
      @sock = raw
    end
    login(user, pass)
  end

  # ---- length encoding (RouterOS variable-length prefix) ---------------------
  def encode_length(len)
    if len < 0x80
      [len].pack("C")
    elsif len < 0x4000
      [(len | 0x8000)].pack("n")
    elsif len < 0x200000
      [(len >> 16) | 0xC0, (len >> 8) & 0xFF, len & 0xFF].pack("C3")
    elsif len < 0x10000000
      [(len >> 24) | 0xE0, (len >> 16) & 0xFF, (len >> 8) & 0xFF, len & 0xFF].pack("C4")
    else
      [0xF0, (len >> 24) & 0xFF, (len >> 16) & 0xFF, (len >> 8) & 0xFF, len & 0xFF].pack("C5")
    end
  end

  def write_word(word)
    b = word.b
    @sock.write(encode_length(b.bytesize))
    @sock.write(b)
  end

  def write_sentence(words)
    words.each { |w| write_word(w) }
    write_word("") # empty word terminates the sentence
  end

  def read_length
    b0 = @sock.read(1).unpack1("C")
    if (b0 & 0x80) == 0x00
      b0
    elsif (b0 & 0xC0) == 0x80
      ((b0 & 0x3F) << 8) | @sock.read(1).unpack1("C")
    elsif (b0 & 0xE0) == 0xC0
      rest = @sock.read(2).unpack("C2")
      ((b0 & 0x1F) << 16) | (rest[0] << 8) | rest[1]
    elsif (b0 & 0xF0) == 0xE0
      rest = @sock.read(3).unpack("C3")
      ((b0 & 0x0F) << 24) | (rest[0] << 16) | (rest[1] << 8) | rest[2]
    else
      rest = @sock.read(4).unpack("C4")
      (rest[0] << 24) | (rest[1] << 16) | (rest[2] << 8) | rest[3]
    end
  end

  def read_word
    len = read_length
    return "" if len.zero?
    @sock.read(len)
  end

  def read_sentence
    words = []
    loop do
      w = read_word
      break if w == ""
      words << w
    end
    words
  end

  # Send a command (array of words), collect reply sentences until !done.
  # Returns array of hashes (one per !re). Raises on !trap/!fatal.
  def talk(words)
    write_sentence(words)
    results = []
    loop do
      sentence = read_sentence
      break if sentence.empty?
      reply = sentence.shift
      attrs = {}
      sentence.each do |w|
        if w.start_with?("=")
          k, v = w[1..].split("=", 2)
          attrs[k] = v
        end
      end
      case reply
      when "!re"   then results << attrs
      when "!done" then break
      when "!trap", "!fatal"
        raise Error, (attrs["message"] || sentence.join(" "))
      end
    end
    results
  end

  def login(user, pass)
    talk(["/login", "=name=#{user}", "=password=#{pass}"])
  rescue Error => e
    raise Error, "login failed: #{e.message}"
  end

  def close
    begin
      talk(["/quit"])
    rescue StandardError
      nil
    end
    @sock.close rescue nil
  end
end

# ============================================================================
# WatchedPorts — keep the FORWARD/DSTNAT queue rule's dst-port list in sync
# with the ports you INTENTIONALLY forward, discovered by a "#domainblock" tag
# in the comment of your static NAT (dst-nat) rules.
#
#   - Tag NAT dstnat rules you want PTR-watched with "#domainblock".
#   - This unions their to-ports (fallback dst-port) and writes that set onto
#     the forward queue FILTER rule (chain=forward, add-src-to-address-list,
#     also tagged "#domainblock").
#   - Dynamic UPnP/NAT-PMP mappings (e.g. torrent 16881) are skipped.
#   - Disabled NAT rules are skipped.
#   - Writes ONLY the forward queue rule; the input queue rule is never touched.
# ============================================================================
module WatchedPorts
  TAG = "#domainblock"

  def self.split_ports(spec)
    return [] if spec.nil? || spec.to_s.strip.empty?
    spec.to_s.split(",").map(&:strip).reject(&:empty?)
  end

  def self.tagged?(comment) = comment.to_s.include?(TAG)
  def self.truthy?(v)       = %w[true yes].include?(v.to_s.strip.downcase)
  def self.nonempty(v)      = (v.nil? || v.to_s.strip.empty?) ? nil : v.to_s.strip
  def self.numeric_key(p)   = (p =~ /\A\d+\z/ ? [0, p.to_i] : [1, p])

  # Union of watched ports from tagged, enabled, static dst-nat rules.
  # Port taken from to-ports (what the forward chain sees post-NAT), falling
  # back to dst-port when the port is not translated.
  def self.derive(nat_rules, exclude_ports: [])
    excl = exclude_ports.map { |p| p.to_s.strip }
    ports = []
    nat_rules.each do |r|
      next unless r["chain"]  == "dstnat"
      next unless r["action"] == "dst-nat"
      next if truthy?(r["disabled"])
      next if truthy?(r["dynamic"])
      next unless tagged?(r["comment"])
      src = nonempty(r["to-ports"]) || nonempty(r["dst-port"])
      next if src.nil?
      ports.concat(split_ports(src))
    end
    ports.uniq.reject { |p| excl.include?(p) }.sort_by { |p| numeric_key(p) }
  end

  def self.forward_queue_rule(filter_rules)
    filter_rules.find do |r|
      r["chain"] == "forward" &&
        r["action"] == "add-src-to-address-list" &&
        tagged?(r["comment"])
    end
  end

  def self.same_set?(current_spec, desired_ports)
    split_ports(current_spec).sort == desired_ports.sort
  end

  # Call once per run, after the ban pass, reusing the connected api.
  def self.reconcile(api, exclude_ports: [], logger: nil, dry_run: false)
    nat    = api.talk(["/ip/firewall/nat/print"])
    desired = derive(nat, exclude_ports: exclude_ports)

    if desired.empty?
      logger&.info "watched-ports: no tagged NAT rules resolved to a port; " \
                   "leaving forward queue rule unchanged (refusing to widen/empty it)"
      return
    end

    filters = api.talk(["/ip/firewall/filter/print"])
    rule = forward_queue_rule(filters)
    if rule.nil?
      logger&.info "watched-ports: forward queue rule not found " \
                   "(chain=forward, add-src-to-address-list, tag #{TAG.inspect})"
      return
    end

    current = rule["dst-port"].to_s
    if same_set?(current, desired)
      logger&.debug "watched-ports: no change (#{desired.join(',')})"
      return
    end

    desired_spec = desired.join(",")
    logger&.info "watched-ports: #{current.empty? ? '(all dstnat)' : current} -> #{desired_spec}"
    return if dry_run

    api.talk(["/ip/firewall/filter/set",
              "=.id=#{rule['.id']}",
              "=dst-port=#{desired_spec}"])
    logger&.info "watched-ports: forward queue rule updated"
  end
end

# ============================================================================
# Paths — config & patterns live in the SAME directory as this script,
# unless overridden by env vars.
# ============================================================================
SCRIPT_DIR    = File.dirname(File.realpath(__FILE__))
CONFIG_PATH   = ENV.fetch("DOMAINBLOCK_CONFIG",   File.join(SCRIPT_DIR, "config.yml"))
PATTERNS_PATH = ENV.fetch("DOMAINBLOCK_PATTERNS", File.join(SCRIPT_DIR, "domainblock-patterns.txt"))
ASN_PATTERNS_PATH = ENV.fetch("DOMAINBLOCK_ASN_PATTERNS", File.join(SCRIPT_DIR, "domainblock-asn-patterns.txt"))

config = YAML.safe_load(File.read(CONFIG_PATH))

ROUTER_HOST = config.fetch("router_host")
ROUTER_PORT = config.fetch("router_port", 8728).to_i
ROUTER_USER = config.fetch("router_user", "domainblock")
ROUTER_PASS = config.fetch("router_pass")
ROUTER_TLS  = config.fetch("router_tls", false)

CHECK_LIST  = config.fetch("check_list",  "domainblock-check")
BANNED_LIST = config.fetch("banned_list", "domainblock-banned")
BAN_TIMEOUT = config.fetch("ban_timeout", "10d")   # ban length; default 10 days
DNS_TIMEOUT = config.fetch("dns_timeout", 3).to_i

# Sliding ban expiry. Two small passthrough firewall rules (see README) record
# every packet from an already-banned IP into HIT_LIST just before the drop
# rule. Each run, any banned IP found in HIT_LIST gets its ban timeout reset to
# BAN_TIMEOUT, so a ban only runs out after the attacker has been quiet for a
# full ban_timeout. Without the hit-recorder rules HIT_LIST stays empty and
# nothing changes: bans simply expire BAN_TIMEOUT after they were set.
BAN_EXTEND = config.fetch("ban_extend", true)
HIT_LIST   = config.fetch("hit_list", "domainblock-hit")

# ASN / datacenter check: a second, independent signal alongside PTR matching.
# Looks up each unmatched candidate's Autonomous System via Team Cymru's
# whois-over-DNS service (asn.cymru.com) — plain DNS TXT queries, the same
# stdlib Resolv already used for PTR, no gem and no local GeoIP/ASN database
# to maintain. Catches datacenter IPs that simply have no PTR record at all,
# which PTR matching structurally cannot see. Off by default.
ASN_CHECK = config.fetch("asn_check", false)

# Watched-ports auto-management (forward/DSTNAT queue rule dst-port sync).
# Enabled by default; set `watched_ports_manage: false` in config to turn off.
WATCHED_MANAGE  = config.fetch("watched_ports_manage", true)
WATCHED_EXCLUDE = config.fetch("exclude_ports", [])
WATCHED_DRYRUN  = (ENV["DOMAINBLOCK_DRYRUN"] == "1")

# Ban-cache persistence: survive router reboots (dynamic bans are wiped on
# restart) and script restarts. The cache file on disk is the source of truth.
# Restore refills the router from cache (blind — no PTR re-check); persist
# rewrites the cache from the router's current banned list. Both run only every
# Nth run, throttled by a counter in /tmp (cleared on Linux reboot, so the first
# run after a Linux reboot is treated as due).
BAN_CACHE_ON      = config.fetch("ban_cache", true)
BAN_CACHE_FILE    = File.expand_path(config.fetch("ban_cache_file", "ban-cache.txt"), SCRIPT_DIR)
BAN_CACHE_EVERY   = config.fetch("ban_cache_every", 60).to_i   # 60 runs @30s = 30 min
BAN_CACHE_COUNTER = config.fetch("ban_cache_counter", "/tmp/domainblock-run-counter")

# Recon log: append every candidate's PTR-lookup verdict to a CSV so you can
# spot NEW attacker domain clusters that aren't in your patterns yet. Records
# the PTR the script already computes (no extra DNS). Off by default.
# Format:  timestamp,ip,ptr,verdict,detail
#   verdict = banned-ptr | banned-asn | no-match | no-ptr
#   detail  = the matched PTR pattern for banned-ptr; "AS<num> <name>" for
#             banned-asn, or for no-match/no-ptr rows where an ASN lookup was
#             performed but didn't match domainblock-asn-patterns.txt yet —
#             handy for spotting new hosting providers worth adding.
SEEN_LOG_ON   = config.fetch("seen_log", false)
SEEN_LOG_FILE = SEEN_LOG_ON ? File.expand_path(config.fetch("seen_log_file", "seen.csv"), SCRIPT_DIR) : nil

logger = Logger.new($stdout)
logger.level = (ENV["DOMAINBLOCK_DEBUG"] == "1") ? Logger::DEBUG : Logger::INFO
logger.formatter = proc { |sev, time, _p, msg| "#{time.strftime('%Y-%m-%d %H:%M:%S')} #{sev} #{msg}\n" }

# ============================================================================
# Patterns
# ============================================================================
def load_patterns(path, logger, label: "Patterns")
  unless File.exist?(path)
    logger.warn "#{label} file #{path} not found; nothing will be banned via this signal."
    return []
  end
  File.readlines(path).filter_map do |line|
    line = line.strip
    next if line.empty? || line.start_with?("#")
    line.downcase
  end
end

# Convert a glob like *.googleusercontent.com into an anchored Regexp.
# '*' matches one or more DNS labels.
def glob_to_regexp(glob)
  escaped = Regexp.escape(glob).gsub('\*', '[^.]+(?:\.[^.]+)*')
  /\A#{escaped}\z/i
end

def hostname_matches?(hostname, patterns)
  h = hostname.downcase.sub(/\.\z/, "")
  patterns.any? { |p| glob_to_regexp(p).match?(h) }
end

# ASN "AS Name" strings are free text (company names, commas, dashes) — not
# DNS labels — so this uses a plain case-insensitive shell glob rather than
# the label-anchored regexp above.
def asn_name_matches?(asn_name, patterns)
  return false if asn_name.nil?
  patterns.any? { |p| File.fnmatch(p, asn_name, File::FNM_CASEFOLD) }
end

# ============================================================================
# Reverse DNS
# ============================================================================
def reverse_lookup(ip, timeout)
  Resolv::DNS.open do |dns|
    dns.timeouts = timeout
    dns.getnames(ip).map(&:to_s)
  end
rescue Resolv::ResolvError, IOError, SystemCallError, Timeout::Error
  []
end

# ============================================================================
# ASN lookup (Team Cymru whois-over-DNS) — only called when PTR matching
# didn't already ban the IP, so this adds no extra queries for the common
# case. Protocol: https://asn.cymru.com/#whois — two plain TXT queries.
# ============================================================================
def txt_lookup(name, timeout)
  Resolv::DNS.open do |dns|
    dns.timeouts = timeout
    dns.getresources(name, Resolv::DNS::Resource::IN::TXT).map { |r| r.strings.join }
  end
rescue Resolv::ResolvError, IOError, SystemCallError, Timeout::Error
  []
end

def asn_lookup(ip, timeout)
  octets = ip.split(".").reverse.join(".")
  origin = txt_lookup("#{octets}.origin.asn.cymru.com", timeout).first
  return nil unless origin

  asn = origin.split("|").first.to_s.strip.split(" ").first
  return nil if asn.nil? || asn.empty?

  name_rec = txt_lookup("AS#{asn}.asn.cymru.com", timeout).first
  return nil unless name_rec

  fields = name_rec.split("|").map(&:strip)
  { asn: asn, name: fields[4] }
end

# Append one recon record. Best-effort: never let a logging failure disrupt the
# ban pass. ptr may be empty (no-ptr). Commas/newlines in the PTR are sanitised.
def seen_log_append(path, ip, ptr, verdict, detail: "")
  return if path.nil?
  safe_ptr    = ptr.to_s.tr(",\n\r", "   ").strip
  safe_detail = detail.to_s.tr(",\n\r", "   ").strip
  line = "#{Time.now.strftime('%Y-%m-%dT%H:%M:%S')},#{ip},#{safe_ptr},#{verdict},#{safe_detail}\n"
  File.open(path, "a") { |f| f.write(line) }
rescue SystemCallError
  nil
end

# ============================================================================
# BanCache — persist banned IPs across router reboots (dynamic address-list
# entries are wiped on restart) and across script/service restarts.
#
#   restore(api): ONLY if the router has rebooted since the cache was last
#                 written, re-add cached IPs that are still within their ban
#                 (cached expiry in the future), with the REMAINING time and
#                 their cached comment. Blind — no PTR re-check. Runs BEFORE
#                 the ban pass so a reboot-emptied router is refilled first.
#                 Without a reboot nothing is restored, so bans that expired or
#                 that you removed by hand stay gone.
#   persist(api): rewrite the cache from the router's current banned list,
#                 recording each entry's expiry. Atomic (temp + rename).
#
# Cache line format:  <ip>\t<comment>\t<expires-epoch|never>
# Legacy two-column lines (<ip>\t<comment>, no expiry) are never restored; the
# next persist rewrites the file in the new format.
# ============================================================================
module BanCache
  # Returns true if this run should refresh (restore+persist). Throttled by a
  # counter in /tmp. Missing counter (e.g. after a Linux reboot) => due now.
  def self.due?(counter_path, every)
    every = 1 if every < 1
    n = (File.exist?(counter_path) ? File.read(counter_path).to_i : 0) + 1
    begin
      File.write(counter_path, n.to_s)
    rescue SystemCallError
      # if /tmp isn't writable, treat every run as due rather than silently skip
      return true
    end
    (n % every).zero?
  end

  # RouterOS duration ("1w1d13h52m12s", "1d13:52:12", "00:10:00") -> seconds.
  # nil if it can't be parsed.
  def self.parse_duration(str)
    str = str.to_s.strip
    return nil if str.empty?
    if (m = str.match(/\A(?:(\d+)w)?(?:(\d+)d)?(\d+):(\d+):(\d+)\z/))
      w, d, h, mi, se = m.captures.map(&:to_i)
    elsif (m = str.match(/\A(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?\z/)) && !m[0].empty?
      w, d, h, mi, se = m.captures.map(&:to_i)
    else
      return nil
    end
    ((w * 7 + d) * 24 + h) * 3600 + mi * 60 + se
  end

  def self.router_uptime(api)
    r = api.talk(["/system/resource/print", "=.proplist=uptime"]).first
    parse_duration(r && r["uptime"])
  rescue RouterOS::Error
    nil
  end

  # {ip => [comment, expiry]}; expiry is an epoch Integer, :never, or nil for a
  # legacy line that carries none.
  def self.read_cache(path)
    return {} unless File.exist?(path)
    File.readlines(path).each_with_object({}) do |line, h|
      ip, comment, exp = line.chomp.split("\t", 3)
      next if ip.nil? || ip.strip.empty?
      expiry = case exp.to_s.strip
               when ""      then nil
               when "never" then :never
               else exp.to_i
               end
      h[ip.strip] = [(comment || ""), expiry]
    end
  rescue SystemCallError
    {}
  end

  def self.write_cache(path, entries)
    tmp = "#{path}.tmp.#{Process.pid}"
    File.open(tmp, "w") do |f|
      entries.each { |ip, comment, expiry| f.puts("#{ip}\t#{comment}\t#{expiry}") }
    end
    File.rename(tmp, path)   # atomic on same filesystem
  rescue SystemCallError => e
    File.delete(tmp) if File.exist?(tmp)
    raise e
  end

  # Has the router rebooted since the cache file was last written? Compares the
  # router's uptime with the cache's age. If uptime can't be read, fall back to
  # "the banned list is empty", which is what a reboot leaves behind.
  def self.rebooted_since_persist?(api, cache_file, banned_count)
    uptime = router_uptime(api)
    return uptime < (Time.now - File.mtime(cache_file)) unless uptime.nil?
    banned_count.zero?
  rescue SystemCallError
    true
  end

  # Refill the router after a reboot. Skips entries whose ban has run out and
  # legacy lines with no expiry; adds each remaining IP with the time it had left.
  def self.restore(api, banned_list:, timeout:, cache_file:, logger:)
    cached = read_cache(cache_file)
    return if cached.empty?

    banned = api.talk(["/ip/firewall/address-list/print",
                       "?list=#{banned_list}", "=.proplist=address"])
    unless rebooted_since_persist?(api, cache_file, banned.size)
      logger.debug "ban-cache: router has not rebooted since last persist; nothing to restore"
      return
    end
    already = banned.map { |e| e["address"] }.compact.to_set

    restored = skipped = 0
    now = Time.now.to_i
    cached.each do |ip, (comment, expiry)|
      next if already.include?(ip)
      if expiry.nil? || (expiry != :never && expiry <= now)
        skipped += 1
        next
      end
      args = ["/ip/firewall/address-list/add",
              "=list=#{banned_list}", "=address=#{ip}",
              "=comment=#{comment.empty? ? "domainblock: restored from cache" : comment}"]
      args << "=timeout=#{expiry - now}s" unless expiry == :never
      begin
        api.talk(args)
        restored += 1
      rescue RouterOS::Error => e
        logger.debug "ban-cache: restore #{ip} skipped: #{e.message}"
      end
    end
    logger.info "ban-cache: router rebooted; restored #{restored} IP(s) from cache" \
                "#{skipped.positive? ? ", skipped #{skipped} expired/legacy" : ''}"
  end

  # Rewrite the cache to mirror the router's current banned list.
  def self.persist(api, banned_list:, cache_file:, logger:)
    banned = api.talk(["/ip/firewall/address-list/print",
                       "?list=#{banned_list}",
                       "=.proplist=address,comment,timeout"])
    now = Time.now.to_i
    entries = banned.filter_map do |e|
      ip = e["address"]
      next if ip.nil? || ip.strip.empty?
      remaining = parse_duration(e["timeout"])
      expiry = e["timeout"].to_s.strip.empty? ? "never" : (remaining && now + remaining)
      next if expiry.nil?   # unparseable timeout: leave it out rather than guess
      [ip.strip, (e["comment"] || "").tr("\t\n", "  "), expiry]
    end
    write_cache(cache_file, entries)
    logger.debug "ban-cache: persisted #{entries.size} IP(s) to #{cache_file}"
  end
end

# ============================================================================
# Sliding ban expiry — extend the ban of every banned IP that is still hitting
# the router. The hit-recorder firewall rules add such IPs to HIT_LIST (a short
# lived dynamic list); we reset their ban timeout to the full ban_timeout.
# Returns the number of bans extended. Idempotent, and a no-op while nobody
# banned is knocking.
# ============================================================================
def extend_active_bans(api, banned_list:, hit_list:, timeout:, logger:)
  hits = api.talk(["/ip/firewall/address-list/print",
                   "?list=#{hit_list}", "=.proplist=address"])
  return 0 if hits.empty?

  hit_ips = Set.new(hits.map { |e| e["address"] }.compact)
  entries = api.talk(["/ip/firewall/address-list/print",
                      "?list=#{banned_list}", "=.proplist=.id,address"])
  extended = 0
  entries.each do |e|
    next unless hit_ips.include?(e["address"])
    begin
      api.talk(["/ip/firewall/address-list/set",
                "=.id=#{e['.id']}", "=timeout=#{timeout}"])
      extended += 1
      logger.debug "EXTENDED #{e['address']} (still hitting while banned)"
    rescue RouterOS::Error => err
      logger.warn "Failed to extend ban of #{e['address']}: #{err.message}"
    end
  end
  extended
end

# ============================================================================
# --examine ADDRESS — ad-hoc lookup + verdict for one IP, run via the router
# connection Main already opens. Never touches the check_list queue, ban
# cache, or watched-ports logic; it's a separate, self-contained path that
# exits right after. Plain `puts` output (not the timestamped logger) since
# this is meant to be read directly at a terminal, not parsed from a log.
# ============================================================================
def examine_address(ip, api:, patterns:, asn_patterns:, banned_list:, ban_timeout:,
                     dns_timeout:, asn_check:, skip_confirm:)
  begin
    IPAddr.new(ip)
  rescue IPAddr::Error
    puts "#{ip} is not a valid IP address."
    return 1
  end

  puts "Examining #{ip}"
  puts "-" * 60

  names = reverse_lookup(ip, dns_timeout)
  puts "PTR:              #{names.empty? ? '(none)' : names.join(', ')}"

  ptr_match = names.find { |n| hostname_matches?(n, patterns) }
  puts "PTR match:        #{ptr_match ? "YES — #{ptr_match}" : 'no'}"

  asn_info  = nil
  asn_match = false
  if asn_check
    asn_info = asn_lookup(ip, dns_timeout)
    if asn_info
      puts "ASN:              AS#{asn_info[:asn]} #{asn_info[:name]}"
      asn_match = asn_name_matches?(asn_info[:name], asn_patterns)
      puts "ASN match:        #{asn_match ? "YES — #{asn_info[:name]}" : 'no'}"
    else
      puts "ASN:              (lookup failed or no data)"
    end
  else
    puts "ASN:              (asn_check is off in config.yml — skipped)"
  end

  existing = api.talk(["/ip/firewall/address-list/print",
                       "?list=#{banned_list}", "?address=#{ip}",
                       "=.proplist=comment,timeout"])
  puts "-" * 60
  if existing.any?
    puts "Currently banned: YES (#{existing.first['comment']}, expires in #{existing.first['timeout']})"
    puts "Already on #{banned_list} — nothing to do."
    return 0
  end
  puts "Currently banned: no"

  reason = ptr_match ? "PTR #{ptr_match}" : (asn_match ? "ASN AS#{asn_info[:asn]} #{asn_info[:name]}" : nil)

  unless reason
    puts "Verdict:          would NOT be banned — no pattern match."
    return 0
  end

  puts "Verdict:          WOULD be banned (#{reason})"

  proceed = skip_confirm
  unless proceed
    print "Ban #{ip} now? [y/N]: "
    answer = $stdin.gets
    proceed = !!(answer && answer.strip.downcase.start_with?("y"))
  end

  unless proceed
    puts "Not banning (pass -y/--yes to skip this prompt)."
    return 0
  end

  comment = "domainblock: #{reason} @#{Time.now.strftime('%Y-%m-%dT%H:%M:%S')} (via --examine)"
  api.talk(["/ip/firewall/address-list/add",
            "=list=#{banned_list}", "=address=#{ip}",
            "=timeout=#{ban_timeout}", "=comment=#{comment}"])
  puts "Banned #{ip} (#{reason})"
  0
end

# ============================================================================
# Main
# ============================================================================
patterns = load_patterns(PATTERNS_PATH, logger)
logger.info "Loaded #{patterns.size} pattern(s) from #{PATTERNS_PATH}"

asn_patterns = ASN_CHECK ? load_patterns(ASN_PATTERNS_PATH, logger, label: "ASN patterns") : []
logger.info "Loaded #{asn_patterns.size} ASN pattern(s) from #{ASN_PATTERNS_PATH}" if ASN_CHECK

exit 0 if patterns.empty? && asn_patterns.empty? && OPTIONS[:examine].nil?

begin
  api = RouterOS.new(host: ROUTER_HOST, port: ROUTER_PORT, user: ROUTER_USER,
                     pass: ROUTER_PASS, tls: ROUTER_TLS)
rescue StandardError => e
  logger.error "Cannot connect to RouterOS #{ROUTER_HOST}:#{ROUTER_PORT} -> #{e.class}: #{e.message}"
  exit 1
end

if OPTIONS[:examine]
  begin
    status = examine_address(OPTIONS[:examine], api: api, patterns: patterns, asn_patterns: asn_patterns,
                              banned_list: BANNED_LIST, ban_timeout: BAN_TIMEOUT, dns_timeout: DNS_TIMEOUT,
                              asn_check: ASN_CHECK, skip_confirm: OPTIONS[:yes])
    exit status
  ensure
    api.close
  end
end

begin
  # Decide once whether this run refreshes the ban cache (restore + persist).
  # Force a refresh if the cache file doesn't exist yet, so a fresh install
  # seeds ban-cache.txt from the router's current banned list on the very first
  # run instead of waiting for the counter to come due.
  cache_missing = BAN_CACHE_ON && !File.exist?(BAN_CACHE_FILE)
  cache_due = BAN_CACHE_ON &&
              (cache_missing || BanCache.due?(BAN_CACHE_COUNTER, BAN_CACHE_EVERY))
  logger.info "ban-cache: no cache file yet, seeding from router this run" if cache_missing

  # Restore BEFORE the ban pass so a reboot-emptied router is refilled first
  # (and the later persist never overwrites the cache with an empty list).
  if cache_due
    begin
      BanCache.restore(api, banned_list: BANNED_LIST, timeout: BAN_TIMEOUT,
                       cache_file: BAN_CACHE_FILE, logger: logger)
    rescue RouterOS::Error => e
      logger.warn "ban-cache: restore failed: #{e.message}"
    end
  end

  check = api.talk(["/ip/firewall/address-list/print",
                    "?list=#{CHECK_LIST}", "=.proplist=address"])
  banned = api.talk(["/ip/firewall/address-list/print",
                     "?list=#{BANNED_LIST}", "=.proplist=address"])

  already = Set.new(banned.map { |e| e["address"] })
  candidates = check.map { |e| e["address"] }.compact.uniq.reject { |ip| already.include?(ip) }

  logger.info "Queue #{CHECK_LIST}: #{check.size} entr(y/ies), #{candidates.size} new IP(s) to check"

  banned_now = 0
  candidates.each do |ip|
    begin
      IPAddr.new(ip)
    rescue IPAddr::Error
      next
    end

    names     = reverse_lookup(ip, DNS_TIMEOUT)
    ptr_match = names.find { |n| hostname_matches?(n, patterns) }

    asn_info = nil
    if ptr_match
      reason  = "PTR #{ptr_match}"
      comment = "domainblock: PTR #{ptr_match} @#{Time.now.strftime('%Y-%m-%dT%H:%M:%S')}"
    elsif ASN_CHECK && (asn_info = asn_lookup(ip, DNS_TIMEOUT)) && asn_name_matches?(asn_info[:name], asn_patterns)
      reason  = "ASN AS#{asn_info[:asn]} #{asn_info[:name]}"
      comment = "domainblock: #{reason} @#{Time.now.strftime('%Y-%m-%dT%H:%M:%S')}"
    else
      ptr_desc   = names.empty? ? "(no PTR)" : names.join(", ")
      asn_desc   = asn_info ? " / AS#{asn_info[:asn]} #{asn_info[:name]}" : ""
      asn_detail = asn_info ? "AS#{asn_info[:asn]} #{asn_info[:name]}" : ""
      logger.debug "#{ip} -> #{ptr_desc}#{asn_desc} (no match)"
      seen_log_append(SEEN_LOG_FILE, ip, names.first, names.empty? ? "no-ptr" : "no-match",
                       detail: asn_detail) if SEEN_LOG_ON
      next
    end

    begin
      api.talk(["/ip/firewall/address-list/add",
                "=list=#{BANNED_LIST}", "=address=#{ip}",
                "=timeout=#{BAN_TIMEOUT}", "=comment=#{comment}"])
      banned_now += 1
      logger.info "BANNED #{ip} (#{reason})"
      seen_log_append(SEEN_LOG_FILE, ip, names.first, ptr_match ? "banned-ptr" : "banned-asn",
                       detail: ptr_match || "AS#{asn_info[:asn]} #{asn_info[:name]}") if SEEN_LOG_ON
    rescue RouterOS::Error => e
      if e.message.include?("already have")
        logger.debug "#{ip} already banned"
      else
        logger.warn "Failed to ban #{ip}: #{e.message}"
      end
    end
  end

  extended_now = 0
  if BAN_EXTEND
    begin
      extended_now = extend_active_bans(api, banned_list: BANNED_LIST, hit_list: HIT_LIST,
                                        timeout: BAN_TIMEOUT, logger: logger)
    rescue RouterOS::Error => e
      logger.warn "ban-extend: #{e.message}"
    end
  end

  logger.info "Run complete: #{banned_now} new ban(s)" \
              "#{extended_now.positive? ? ", #{extended_now} extended" : ''}"

  # Keep the forward/DSTNAT queue rule's dst-port list in sync with tagged NAT.
  if WATCHED_MANAGE
    begin
      WatchedPorts.reconcile(api,
                             exclude_ports: WATCHED_EXCLUDE,
                             logger: logger,
                             dry_run: WATCHED_DRYRUN)
    rescue RouterOS::Error => e
      logger.warn "watched-ports: reconcile failed: #{e.message}"
    end
  end

  # Persist the router's current banned list back to the cache (same cadence as
  # restore). Runs AFTER the ban pass so newly-added bans are captured, and
  # after restore so the cache is never overwritten with a post-reboot-empty
  # list. Manual unbans propagate out of the cache here.
  if cache_due
    begin
      BanCache.persist(api, banned_list: BANNED_LIST,
                       cache_file: BAN_CACHE_FILE, logger: logger)
    rescue RouterOS::Error, SystemCallError => e
      logger.warn "ban-cache: persist failed: #{e.message}"
    end
  end
ensure
  api.close
end

# Ruby's answer to each line of a file made by lines.py: ruby answer.rb < lines.txt > answers.txt
require "json"
require_relative "../../packages/guards-rb/lib/guards_md"

def text(field)
  JSON.parse("[#{field}]")[0]
end

def shown(policy)
  "ok\t#{JSON.generate(policy["piiRedaction"]["denyPaths"])}\t#{JSON.generate(policy)}"
end

def judge(path, patterns)
  GuardsMd.match_deny_path?(path, patterns) ? "closed" : "open"
end

def answer(f)
  stage = ""
  return judge(f[2], [f[1]]) if f[0] == "match"
  policy = GuardsMd.parse_policy(text(f[1]))
  return shown(policy) if f[0] == "parse"
  return judge(f[2], policy["piiRedaction"]["denyPaths"]) if f[0] == "fmatch"
  stage = "lower "
  child = text(f[3])
  child = GuardsMd.parse_policy(child) unless f[0] == "lower"
  merged = GuardsMd.merge_policies(policy, child, f[2])
  f[0] == "mmatch" ? judge(f[4], merged["piiRedaction"]["denyPaths"]) : shown(merged)
rescue GuardsMd::ParseError => e
  "error\t#{stage}#{e.line || 0}"
end

$stdin.binmode
$stdout.binmode
$stdin.read.force_encoding("UTF-8").split("\n", -1)[0...-1].each do |line|
  said = begin
    answer(line.split("\t", -1))
  rescue StandardError, SystemStackError => e
    "broke\t#{e.class} #{e.message.split.join(" ")[0, 160]}"
  end
  $stdout.write(said, "\n")
end

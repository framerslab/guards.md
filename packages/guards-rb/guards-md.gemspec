# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "guards-md"
  spec.version = "1.3.1"
  spec.authors = ["Framers Lab, Inc."]
  spec.email = ["team@manic.agency"]

  spec.summary = "Zero-dependency Ruby policy parser, deny_paths matcher, and streaming secret/PII redactor for GUARDS.md 1.0."
  spec.description = "Zero-dependency Ruby 3.1+ policy parser, monotonic subdirectory policy inheritance, deny_paths glob matcher, CLI, stdio MCP server, and bounded-holdback streaming secret and PII redactor for GUARDS.md 1.0."
  spec.homepage = "https://www.guards.md/"
  spec.license = "Apache-2.0"
  spec.required_ruby_version = ">= 3.1"

  spec.files = [
    "lib/guards_md.rb",
    "exe/guards-md",
    "README.md"
  ]
  spec.bindir = "exe"
  spec.executables = ["guards-md"]
  spec.require_paths = ["lib"]

  spec.metadata = {
    "homepage_uri" => "https://www.guards.md/",
    "source_code_uri" => "https://github.com/framerslab/guards.md",
    "rubygems_mfa_required" => "true"
  }
end

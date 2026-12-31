# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "guards-md"
  spec.version = "1.3.2"
  spec.authors = ["Framers Lab, Inc."]
  spec.email = ["team@frame.dev"]

  spec.summary = "Reads a GUARDS.md file, checks a path against its list, and takes secrets out of text."
  spec.description = "AI agent guardrails from a GUARDS.md file: says whether a path is closed, and takes keys, passwords and personal data out of text, also while a model is writing it. For Ruby 3.1 and newer."
  spec.homepage = "https://www.guards.md/"
  spec.license = "Apache-2.0"
  spec.required_ruby_version = ">= 3.1"

  spec.files = [
    "lib/guards_md.rb",
    "exe/guards-md",
    "fixtures.json",
    "README.md",
    *(File.exist?("LICENSE") ? ["LICENSE"] : [])
  ]
  spec.bindir = "exe"
  spec.executables = ["guards-md"]
  spec.require_paths = ["lib"]

  spec.metadata = {
    "homepage_uri" => "https://www.guards.md/",
    "source_code_uri" => "https://github.com/framerslab/guards.md"
  }
end

defmodule GuardsMd.MixProject do
  use Mix.Project

  def project do
    [
      app: :guards_md,
      version: "1.5.1",
      elixir: "~> 1.15",
      description:
        "AI agent guardrails from a GUARDS.md file: says whether a path is closed, " <>
          "and takes keys, passwords and personal data out of text, also while a model " <>
          "is writing it. For Elixir 1.15 and newer.",
      package: [
        name: "guards_md",
        licenses: ["Apache-2.0"],
        links: %{
          "Homepage" => "https://www.guards.md/",
          "GitHub" => "https://github.com/framerslab/guards.md"
        },
        files: ~w(lib priv mix.exs README.md LICENSE .formatter.exs)
      ],
      deps: deps(Mix.env())
    ]
  end

  defp deps(:dev), do: [{:ex_doc, "~> 0.34", only: :dev, runtime: false}]
  defp deps(_), do: []
end

defmodule GuardsMd.Policy do
  @moduledoc """
  GUARDS.md settings. Pattern strings in `redaction.deny_paths` are in long form.
  `action_order` lists the names in file order for callers iterating `actions`.
  `declared_paths` distinguishes explicit child lists from root defaults.
  """

  defstruct guards_spec: "1.0",
            actions: %{},
            action_order: [],
            issuer: "Framers Lab, Inc.",
            standard: "GUARDS.md 1.0",
            license: "Apache-2.0",
            mode: "enforce",
            preset: "coding-agent",
            allow_subdir_relax: false,
            declared_paths: [],
            boundaries: %{
              input: "redact",
              tool_call: "block_secrets",
              tool_output: "redact",
              stream_output: "redact",
              memory_write: "redact"
            },
            redaction: %{
              enabled: true,
              presets: ~w(secrets pii financial clinical),
              categories: nil,
              style: "placeholder",
              code_diff_immunity: true,
              holdback_chars: 256,
              max_token_chars: 2048,
              max_block_chars: 4096,
              vault_enabled: false,
              vault_allow_tools: %{},
              deny_paths: ~w(
                **/.env **/.env.* **/*.pem **/*.key **/*id_rsa* **/*id_ed25519* **/*id_ecdsa*
              ),
              allowlist: [],
              denylist: []
            },
            premise_guard: %{
              enabled: true,
              cue_gate: true,
              min_confidence: 0.7,
              revisions: "allow",
              fail_open: true
            }

  @doc "Return the string-keyed representation used by the shared cases."
  def to_map(%__MODULE__{} = policy) do
    policy |> Map.from_struct() |> Map.drop([:declared_paths, :action_order]) |> external()
  end

  defp external(map) when is_map(map) do
    Map.new(map, fn
      {:redaction, value} -> {"piiRedaction", external(value)}
      {:vault_allow_tools, tools} -> {"vaultAllowTools", tools}
      {key, value} when is_binary(key) -> {key, external(value)}
      {key, value} -> {camel(key), external(value)}
    end)
  end

  defp external(value), do: value

  defp camel(key) do
    [head | tail] = String.split(Atom.to_string(key), "_")
    head <> Enum.map_join(tail, &String.capitalize/1)
  end
end

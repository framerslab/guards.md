# Run from packages/guards-ex with mix run ../../conformance/agree/answer.exs.
defmodule Agree do
  alias GuardsMd.{JSON, ParseError, Policy}

  def line(input) do
    answer(:binary.split(input, "\t", [:global]))
  rescue
    error in ParseError -> "error\t#{error.line}"
    error -> "broke\t#{inspect(error.__struct__)}"
  end

  defp answer(["match", pattern, path]), do: judge([pattern], path)

  defp answer([action, raw | fields]) do
    parent = GuardsMd.parse!(JSON.decode!(raw))

    case action do
      "parse" -> shown(parent)
      "fmatch" -> judge(parent, hd(fields))
      _ -> lower(action, parent, fields)
    end
  end

  defp lower(action, parent, [folder, raw | fields]) do
    text = JSON.decode!(raw)
    child = if action == "lower", do: text, else: GuardsMd.parse!(text)
    merged = GuardsMd.merge!(parent, child, folder)
    if action == "mmatch", do: judge(merged, hd(fields)), else: shown(merged)
  rescue
    error in ParseError -> "error\tlower #{error.line}"
  end

  defp shown(policy) do
    "ok\t#{JSON.encode(policy.redaction.deny_paths)}\t#{JSON.encode(Policy.to_map(policy))}"
  end

  defp judge(policy, path) do
    if GuardsMd.closed?(policy, path), do: "closed", else: "open"
  end
end

:ok = :io.setopts(:standard_io, encoding: :latin1)

IO.binread(:stdio, :eof)
|> :binary.split("\n", [:global])
|> Enum.drop(-1)
|> Enum.each(&IO.binwrite(:stdio, [Agree.line(&1), "\n"]))

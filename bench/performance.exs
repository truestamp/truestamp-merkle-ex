# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

# Measures building a tree, and generating and verifying inclusion and consistency
# proofs. It prints an aligned table with a note on each column; --markdown prints the
# README's table instead.
#
#     mix run bench/performance.exs                      (task bench)
#     mix run bench/performance.exs --markdown           (task bench -- --markdown)
#     SIZES=1000,10000 mix run bench/performance.exs     (task bench SIZES=1000,10000)
#
# Timings are wall clock on one scheduler, and each runs in a fresh process so
# no run inherits another run's heap. A build time is the median of three
# builds; proof and verify times are means over up to 10,000 random leaves.

defmodule Truestamp.Merkle.PerformanceBench do
  alias Truestamp.Merkle

  @default_sizes [1_000, 10_000, 100_000]
  @proof_samples 10_000

  # Column headings, and the width each takes in the aligned table.
  @columns [
    {"Leaves", 9},
    {"Depth", 5},
    {"Build", 9},
    {"Build rate", 11},
    {"Tree memory", 11},
    {"Prove", 8},
    {"Verify", 8},
    {"Prove ext.", 10},
    {"Verify ext.", 11},
    {"Proof size", 10}
  ]

  def run do
    format = format!(System.argv())
    sizes = sizes()
    warm_up()
    IO.puts(environment())
    IO.puts("")

    case format do
      :markdown ->
        IO.puts("| " <> Enum.map_join(@columns, " | ", &elem(&1, 0)) <> " |")
        IO.puts("|" <> Enum.map_join(@columns, "|", fn _ -> "---:" end) <> "|")
        Enum.each(sizes, &IO.puts("| " <> Enum.join(row(&1), " | ") <> " |"))

      :text ->
        IO.puts(aligned(Enum.map(@columns, &elem(&1, 0))))
        IO.puts(aligned(Enum.map(@columns, fn {_, width} -> String.duplicate("-", width) end)))
        Enum.each(sizes, &IO.puts(aligned(row(&1))))
        IO.puts(notes())
    end
  end

  defp format!([]), do: :text
  defp format!(["--markdown"]), do: :markdown

  defp format!(args) do
    IO.puts(:stderr, "unknown arguments #{inspect(args)}; the only option is --markdown")
    System.halt(1)
  end

  # Each cell right-aligned to its column's width, two spaces apart.
  defp aligned(cells) do
    cells
    |> Enum.zip(@columns)
    |> Enum.map_join("  ", fn {cell, {_, width}} -> String.pad_leading(cell, width) end)
  end

  defp notes do
    """

      Build        median of three builds of the tree from its leaves, in one process
      Build rate   leaves per second at that median
      Tree memory  the finished tree's size on the heap (1 KB = 1,024 bytes)
      Prove        mean time of inclusion_proof/2 over up to #{format_int(@proof_samples)} random leaves
      Verify       mean time of verify_inclusion/4 over the same leaves' proofs
      Prove ext.   mean time of consistency_proof/3 from as many random older sizes
      Verify ext.  mean time of verify_consistency/4 over those proofs
      Proof size   the binary form of the longest inclusion proof: 16 bytes, and 32 per node
    """
  end

  defp sizes do
    case System.get_env("SIZES") do
      nil -> @default_sizes
      csv -> csv |> String.split(",", trim: true) |> Enum.map(&String.to_integer(String.trim(&1)))
    end
  end

  # One small round first, so the first measured build does not pay for loading
  # and first-call costs.
  defp warm_up do
    leaves = leaves(1_000)
    tree = Merkle.new(leaves)
    {:ok, proof} = Merkle.inclusion_proof(tree, 0)
    true = Merkle.verify_inclusion(hd(leaves), proof, Merkle.tree_head(tree))
  end

  defp environment do
    otp = :erlang.system_info(:otp_release)
    arch = :erlang.system_info(:system_architecture)
    "Elixir #{System.version()}, OTP #{otp}, #{arch}"
  end

  defp row(n) do
    leaves = leaves(n)

    build_us = median(for _ <- 1..3, do: isolated(fn -> time_build(leaves) end))

    tree = Merkle.new(leaves)
    head = Merkle.tree_head(tree)
    indexes = Enum.take_random(0..(n - 1), min(@proof_samples, n))

    proof_us =
      isolated(fn -> per_call_us(indexes, &({:ok, _} = Merkle.inclusion_proof(tree, &1))) end)

    leaf = List.to_tuple(leaves)
    proofs = Enum.map(indexes, &{elem(Merkle.inclusion_proof(tree, &1), 1), elem(leaf, &1)})

    verify_us =
      isolated(fn ->
        per_call_us(proofs, fn {proof, data} ->
          true = Merkle.verify_inclusion(data, proof, head)
        end)
      end)

    olds = Enum.map(indexes, &(&1 + 1))

    prove_ext_us =
      isolated(fn -> per_call_us(olds, &({:ok, _} = Merkle.consistency_proof(tree, &1, n))) end)

    consistency =
      for old <- olds do
        {:ok, old_root} = Merkle.root(tree, old)
        {:ok, proof} = Merkle.consistency_proof(tree, old, n)
        {{old, old_root}, proof}
      end

    verify_ext_us =
      isolated(fn ->
        per_call_us(consistency, fn {old_head, proof} ->
          true = Merkle.verify_consistency(old_head, proof, head)
        end)
      end)

    # Leaf 0's path is as long as any: ceil(log2(n)) nodes.
    {:ok, longest} = Merkle.inclusion_proof(tree, 0)

    [
      format_int(n),
      Integer.to_string(length(longest.inclusion_path)),
      format_ms(build_us),
      format_int(round(n / (build_us / 1_000_000))) <> "/s",
      tree_memory(tree),
      format_us(proof_us),
      format_us(verify_us),
      format_us(prove_ext_us),
      format_us(verify_ext_us),
      "#{byte_size(Merkle.inclusion_proof_to_binary(longest))} B"
    ]
  end

  # Leaf i is the SHA-256 of the leaf number: 32 bytes, as a block's entries are.
  defp leaves(n), do: for(i <- 1..n, do: :crypto.hash(:sha256, <<i::64>>))

  defp time_build(leaves) do
    {us, _tree} = :timer.tc(fn -> Merkle.new(leaves) end)
    us
  end

  defp median(values), do: values |> Enum.sort() |> Enum.at(div(length(values), 2))

  # The finished tree's size on the heap. flat_size/1 counts its one shared term, the
  # root, twice (32 bytes), and runs in linear time where size/1 slows sharply.
  defp tree_memory(tree) do
    bytes = :erts_debug.flat_size(tree) * :erlang.system_info(:wordsize)

    if bytes >= 1_048_576,
      do: "#{Float.round(bytes / 1_048_576, 1)} MB",
      else: "#{Float.round(bytes / 1024, 1)} KB"
  end

  # One untimed pass first, so the timing leaves out copying the tree into the fresh
  # process and that heap's first garbage collections.
  defp per_call_us(inputs, fun) do
    Enum.each(inputs, fun)
    {us, _} = :timer.tc(fn -> Enum.each(inputs, fun) end)
    us / length(inputs)
  end

  # Runs fun in a fresh process and returns its result.
  defp isolated(fun) do
    task = Task.async(fun)
    Task.await(task, :infinity)
  end

  defp format_int(n) do
    n
    |> Integer.to_string()
    |> String.reverse()
    |> String.replace(~r/(\d{3})(?=\d)/, "\\1,")
    |> String.reverse()
  end

  defp format_ms(us) when us >= 1_000_000, do: "#{Float.round(us / 1_000_000, 2)} s"
  defp format_ms(us), do: "#{Float.round(us / 1_000, 1)} ms"

  # ASCII "us": Erlang writes latin1 when stdout is not a terminal.
  defp format_us(us), do: "#{Float.round(us, 1)} us"
end

Truestamp.Merkle.PerformanceBench.run()

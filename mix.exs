# Copyright (c) 2025-2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Truestamp.Merkle.MixProject do
  use Mix.Project

  @version "0.2.0"
  @source_url "https://github.com/truestamp/truestamp-merkle-ex"

  def project do
    [
      app: :truestamp_merkle,
      version: @version,
      # 1.19 or later, on OTP 27 or later. CI tests 1.19.0 (on OTP 28.1.1), 1.20.1 on OTP 27,
      # 28 and 29, and 1.20.5 on OTP 29; see SECURITY.md, Platform requirements.
      elixir: "~> 1.19",
      start_permanent: Mix.env() == :prod,
      elixirc_paths: elixirc_paths(Mix.env()),
      deps: deps(),
      description:
        "RFC 9162 Merkle trees with inclusion and consistency proofs, in pure Elixir, aligned with transparency-dev/merkle and Tessera.",
      package: package(),
      docs: docs(),
      # The PLTs live under _build, which CI caches.
      dialyzer: [plt_core_path: "_build/plts", plt_local_path: "_build/plts"],
      # `mix test --cover` fails below 100%: every line of lib/ and test/support runs.
      test_coverage: [summary: [threshold: 100]],
      source_url: @source_url
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  def application do
    [extra_applications: [:crypto]]
  end

  defp deps do
    [
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false},
      {:stream_data, "~> 1.0", only: :test}
    ]
  end

  # The package ships the library and the documents its docs cite; the tests, the interop
  # programs and the scripts stay in the repository, which the docs link to.
  defp package do
    [
      files:
        ~w(lib .formatter.exs mix.exs README.md SECURITY.md CHANGELOG.md LICENSE vectors/merkle.json),
      licenses: ["Apache-2.0"],
      links: %{"GitHub" => @source_url}
    ]
  end

  defp docs do
    [
      main: "Truestamp.Merkle",
      extras: ["README.md", "SECURITY.md", "CHANGELOG.md", "LICENSE"],
      source_ref: "v#{@version}"
    ]
  end
end

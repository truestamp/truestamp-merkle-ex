module github.com/truestamp/truestamp-merkle-ex/interop/go/codenotary-merkletree

go 1.26.0

require (
	github.com/codenotary/merkletree v0.1.2
	github.com/truestamp/truestamp-merkle-ex/interop/go/ours v0.0.0
)

replace github.com/truestamp/truestamp-merkle-ex/interop/go/ours => ../ours

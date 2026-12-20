module github.com/truestamp/truestamp-merkle-ex/interop/go/sigsum-go

go 1.25.0

require (
	github.com/truestamp/truestamp-merkle-ex/interop/go/ours v0.0.0
	sigsum.org/sigsum-go v0.14.1
)

replace github.com/truestamp/truestamp-merkle-ex/interop/go/ours => ../ours

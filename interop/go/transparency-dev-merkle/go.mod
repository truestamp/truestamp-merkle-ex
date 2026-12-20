module github.com/truestamp/truestamp-merkle-ex/interop/go/transparency-dev-merkle

go 1.22.7

require (
	github.com/google/trillian v1.4.2
	github.com/transparency-dev/merkle v0.0.3-0.20261202192759-29b90f24a06d
	github.com/truestamp/truestamp-merkle-ex/interop/go/ours v0.0.0
)

replace github.com/truestamp/truestamp-merkle-ex/interop/go/ours => ../ours

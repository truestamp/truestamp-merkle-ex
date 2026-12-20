module github.com/truestamp/truestamp-merkle-ex/interop/go/production-logs

go 1.25.0

require (
	github.com/cosmos/ics23/go v0.11.0
	github.com/transparency-dev/formats v0.1.1
	github.com/transparency-dev/merkle v0.0.2
	github.com/transparency-dev/serverless-log v0.0.0-20260922103222-068d1cc47e5e
	github.com/transparency-dev/tessera v1.0.4
	golang.org/x/mod v0.40.0
	github.com/truestamp/truestamp-merkle-ex/interop/go/ours v0.0.0
)

require (
	github.com/cosmos/gogoproto v1.7.0 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

replace github.com/truestamp/truestamp-merkle-ex/interop/go/ours => ../ours

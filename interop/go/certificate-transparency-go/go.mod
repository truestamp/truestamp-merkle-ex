module github.com/truestamp/truestamp-merkle-ex/interop/go/certificate-transparency-go

go 1.26.0

require github.com/google/certificate-transparency-go v1.0.16

require (
	github.com/golang/protobuf v1.5.4 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/net v0.59.0 // indirect
	google.golang.org/protobuf v1.33.0 // indirect
)

require github.com/truestamp/truestamp-merkle-ex/interop/go/ours v0.0.0

replace github.com/truestamp/truestamp-merkle-ex/interop/go/ours => ../ours

module github.com/truestamp/truestamp-merkle-ex/interop/go/tessera

go 1.26.0

require (
	github.com/transparency-dev/formats v0.1.2-0.20261013130728-340a9e55b2b7
	github.com/transparency-dev/merkle v0.0.3-0.20261202192759-29b90f24a06d
	github.com/transparency-dev/tessera v1.0.3-0.20261216093414-6233b32447b0
	github.com/truestamp/truestamp-merkle-ex/interop/go/ours v0.0.0
	golang.org/x/mod v0.43.0
)

require (
	filippo.io/mldsa v1.0.0 // indirect
	github.com/cenkalti/backoff/v5 v5.0.3 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/hashicorp/golang-lru/v2 v2.0.7 // indirect
	github.com/transparency-dev/witness v0.0.0-20261210140624-beb422d5c80e // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	k8s.io/klog/v2 v2.140.0 // indirect
)

replace github.com/truestamp/truestamp-merkle-ex/interop/go/ours => ../ours

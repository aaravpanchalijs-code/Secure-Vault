.PHONY: wasm run build

wasm:
	./scripts/build-wasm.sh

run: wasm
	cd frontend && npm run build
	go run ./cmd

build: wasm
	cd frontend && npm run build
	mkdir -p bin
	go build -o bin/securevault ./cmd

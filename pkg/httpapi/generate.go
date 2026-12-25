package httpapi

//go:generate go run ../../tools/httpapi-client-gen -input endpoints.go -output ../../../yuhaiin-react/src/api/generated.ts
//go:generate go run ../../tools/contract-ts-gen -input ../contract -output ../../../yuhaiin-react/src/api/generated-contracts.ts

package pool

import "testing"

func TestPutBufioReaderNil(t *testing.T) {
	PutBufioReader(GetBufioReader(nil, 0))
}

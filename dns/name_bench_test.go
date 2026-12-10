package dns

import (
	"bytes"
	"testing"
)

func TestNewNameWireLengthBoundary(t *testing.T) {
	label := bytes.Repeat([]byte{'a'}, 63)
	for _, tc := range []struct {
		labels [][]byte
		wantErr error
	}{
		{nil, nil},
		{[][]byte{label, label, label, label[:61]}, nil},
		{[][]byte{label, label, label, label[:62]}, ErrNameTooLong},
		{[][]byte{label, label, label, label, nil}, ErrZeroLengthLabel},
		{[][]byte{label, label, label, label, bytes.Repeat([]byte{'b'}, 64)}, ErrLabelTooLong},
	} {
		got, err := NewName(tc.labels)
		if err != tc.wantErr {
			t.Fatalf("NewName got %v, want %v", err, tc.wantErr)
		}
		if err == nil {
			builder := newMessageBuilder()
			builder.WriteName(got)
			want := 1
			for _, label := range tc.labels {
				want += 1 + len(label)
			}
			if len(builder.Bytes()) != want || want > 255 {
				t.Fatalf("wire length %d, want %d", len(builder.Bytes()), want)
			}
		}
	}
}

var benchmarkNameSink Name

func BenchmarkNewNameClientQuery(b *testing.B) {
	for _, tc := range []struct {
		name string
		labels [][]byte
	}{
		{"empty-poll", [][]byte{bytes.Repeat([]byte{'a'}, 28), []byte("t"), []byte("example"), []byte("com")}},
		{"data-query", [][]byte{bytes.Repeat([]byte{'a'}, 63), bytes.Repeat([]byte{'b'}, 63), bytes.Repeat([]byte{'c'}, 63), bytes.Repeat([]byte{'d'}, 44), []byte("t"), []byte("example"), []byte("com")}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				name, err := NewName(tc.labels)
				if err != nil {
					b.Fatal(err)
				}
				benchmarkNameSink = name
			}
		})
	}
}

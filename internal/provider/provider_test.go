package provider

import "testing"

func TestNewDockerProvider_RequiresImageRef(t *testing.T) {
	_, err := NewDockerProvider(Args{ImageRef: ""})
	if err == nil {
		t.Fatalf("expected error")
	}
}

func TestNewImageProvider_UnsupportedType(t *testing.T) {
	_, err := NewImageProvider("nope", Args{})
	if err == nil {
		t.Fatalf("expected error")
	}
}

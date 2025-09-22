package layer

import (
	"archive/tar"
	"bytes"
	"context"
	"io/fs"
	"os"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type ManifestKind string

const (
	ManifestKindImage       ManifestKind = "image"
	ManifestKindAttestation ManifestKind = "attestation"
	ManifestKindUnknown     ManifestKind = "unknown"
)

type Manifest struct {
	Name      string      `json:"name"`
	Hash      string      `json:"hash"`
	Layers    []*Layer    `json:"layers"`
	Localpath string      `json:"localpath"`
	Histories []ImageInfo `json:"histories"`
}

type ManifestSummary struct {
	// ID is the content-addressable ID of an image and is the same as the
	// digest of the image manifest.
	//
	// Required: true
	ID string `json:"ID"`

	// Descriptor is the OCI descriptor of the image.
	//
	// Required: true
	Descriptor ocispec.Descriptor `json:"Descriptor"`

	// Indicates whether all the child content (image config, layers) is
	// fully available locally
	//
	// Required: true
	Available bool `json:"Available"`

	// Size is the size information of the content related to this manifest.
	// Note: These sizes only take the locally available content into account.
	//
	// Required: true
	Size struct {
		// Content is the size (in bytes) of all the locally present
		// content in the content store (e.g. image config, layers)
		// referenced by this manifest and its children.
		// This only includes blobs in the content store.
		Content int64 `json:"Content"`

		// Total is the total size (in bytes) of all the locally present
		// data (both distributable and non-distributable) that's related to
		// this manifest and its children.
		// This equal to the sum of [Content] size AND all the sizes in the
		// [Size] struct present in the Kind-specific data struct.
		// For example, for an image kind (Kind == ManifestKindImage),
		// this would include the size of the image content and unpacked
		// image snapshots ([Size.Content] + [ImageData.Size.Unpacked]).
		Total int64 `json:"Total"`
	} `json:"Size"`

	// Kind is the kind of the image manifest.
	//
	// Required: true
	Kind ManifestKind `json:"Kind"`

	// Fields below are specific to the kind of the image manifest.

	// Present only if Kind == ManifestKindImage.
	ImageData *ImageProperties `json:"ImageData,omitempty"`

	// Present only if Kind == ManifestKindAttestation.
	AttestationData *AttestationProperties `json:"AttestationData,omitempty"`
}

type ImageProperties struct {
	// Platform is the OCI platform object describing the platform of the image.
	//
	// Required: true
	Platform ocispec.Platform `json:"Platform"`

	Size struct {
		// Unpacked is the size (in bytes) of the locally unpacked
		// (uncompressed) image content that's directly usable by the containers
		// running this image.
		// It's independent of the distributable content - e.g.
		// the image might still have an unpacked data that's still used by
		// some container even when the distributable/compressed content is
		// already gone.
		//
		// Required: true
		Unpacked int64 `json:"Unpacked"`
	}

	// Containers is an array containing the IDs of the containers that are
	// using this image.
	//
	// Required: true
	Containers []string `json:"Containers"`
}

type AttestationProperties struct {
	// For is the digest of the image manifest that this attestation is for.
	For digest.Digest `json:"For"`
}

func (m *Manifest) GetLayers(ctx context.Context, tarReader *tar.Reader, tempPath string) error {
	return nil
}

/*
*
读取指定文件内容
该函数通过遍历当前目录来查找指定文件并读取其内容。文件内容将被存储在bytes.Buffer中返回。
参数:

	file string - 要读取的文件路径（相对于当前目录）

返回值:

	*bytes.Buffer - 包含文件内容的字节缓冲区
	error - 如果发生错误，返回错误信息

注意事项:
  - file参数是相对路径
  - 如果文件不存在或访问被拒绝，返回错误
  - 该函数会遍历当前目录下的所有文件
  - 读取文件时会阻塞，直到读取完成或发生错误

示例:

	content, err := manifest.File("example.txt")
	if err != nil {
	    // 处理错误
	    return
	}
	// 处理读取到的内容
	fmt.Printf("File content: %s", content.String())
*/
func (m *Manifest) File(file string) (*bytes.Buffer, error) {
	fsys := os.DirFS(m.Localpath)
	buf := []byte{}
	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if path == file {
			buf, err = fs.ReadFile(fsys, path)
			if err != nil {
				return err
			}
			return nil
		}
		return nil
	}); err != nil {
		return bytes.NewBuffer(buf), err
	}
	return bytes.NewBuffer(buf), nil
}

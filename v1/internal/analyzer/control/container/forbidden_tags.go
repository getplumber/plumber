package container

import "github.com/getplumber/plumber/v1/internal/image"

type Image struct {
	Ref      string `json:"ref"`
	Job      string `json:"job"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Resolved bool   `json:"resolved"`
}

type ForbiddenTagsSettings struct {
	Tags                 []string `json:"tags"`
	MustBePinnedByDigest bool     `json:"must_be_pinned_by_digest"`
	ExemptImages         []string `json:"exempt_images"`
}

type forbiddenTagsInput struct {
	Images []taggedImage         `json:"images"`
	Config ForbiddenTagsSettings `json:"config"`
}

type taggedImage struct {
	Image

	Tag        string `json:"tag"`
	Digest     string `json:"digest"`
	Repository string `json:"repository"`
}

func ForbiddenTagsInput(images []Image, s ForbiddenTagsSettings) any {
	in := forbiddenTagsInput{
		Images: []taggedImage{},
		Config: ForbiddenTagsSettings{
			Tags:                 append([]string{}, s.Tags...),
			MustBePinnedByDigest: s.MustBePinnedByDigest,
			ExemptImages:         []string{},
		},
	}
	for _, img := range images {
		tagged := taggedImage{Image: img}
		if img.Resolved {
			ref := image.Parse(img.Ref)
			tagged.Tag, tagged.Digest, tagged.Repository = ref.Tag, ref.Digest, image.Repository(ref.Name)
		}
		in.Images = append(in.Images, tagged)
	}
	for _, pattern := range s.ExemptImages {
		in.Config.ExemptImages = append(in.Config.ExemptImages, image.Pattern(pattern))
	}
	return in
}

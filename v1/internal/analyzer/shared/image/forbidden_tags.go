package image

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Image struct {
	Ref      string `json:"ref"`
	Job      string `json:"job"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Resolved bool   `json:"resolved"`
}

type forbiddenTagsSettings struct {
	Tags                 []string `json:"tags"`
	MustBePinnedByDigest bool     `json:"must_be_pinned_by_digest"`
	ExemptImages         []string `json:"exempt_images"`
}

type forbiddenTagsInput struct {
	Images []taggedImage         `json:"images"`
	Config forbiddenTagsSettings `json:"config"`
}

type taggedImage struct {
	Image

	Tag        string `json:"tag"`
	Digest     string `json:"digest"`
	Repository string `json:"repository"`
}

func ForbiddenTagsInput(images []Image, cfg setting.ForbiddenTags) any {
	in := forbiddenTagsInput{
		Images: []taggedImage{},
		Config: forbiddenTagsSettings{
			Tags:                 append([]string{}, cfg.Tags...),
			MustBePinnedByDigest: cfg.MustBePinnedByDigest,
			ExemptImages:         []string{},
		},
	}
	for _, img := range images {
		tagged := taggedImage{Image: img}
		if img.Resolved {
			ref := ParseReference(img.Ref)
			tagged.Tag, tagged.Digest, tagged.Repository = ref.Tag, ref.Digest, canonicalRepository(ref.Name)
		}
		in.Images = append(in.Images, tagged)
	}
	for _, pattern := range cfg.ExemptImages {
		in.Config.ExemptImages = append(in.Config.ExemptImages, canonicalPattern(pattern))
	}
	return in
}

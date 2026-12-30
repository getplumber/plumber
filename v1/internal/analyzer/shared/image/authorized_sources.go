// Package image reads image references and builds the inputs of the image checks of both providers.
package image

type AuthorizedSourcesSettings struct {
	TrustedURLs                  []string `json:"trusted_urls"`
	TrustDockerHubOfficialImages bool     `json:"trust_docker_hub_official_images"`
}

type authorizedSourcesInput struct {
	Images []sourcedImage            `json:"images"`
	Config AuthorizedSourcesSettings `json:"config"`
}

type sourcedImage struct {
	Image

	Source   string `json:"source"`
	Tag      string `json:"tag"`
	Digest   string `json:"digest"`
	Official bool   `json:"official"`
}

func AuthorizedSourcesInput(images []Image, s AuthorizedSourcesSettings) any {
	in := authorizedSourcesInput{
		Images: []sourcedImage{},
		Config: AuthorizedSourcesSettings{
			TrustedURLs:                  append([]string{}, s.TrustedURLs...),
			TrustDockerHubOfficialImages: s.TrustDockerHubOfficialImages,
		},
	}
	for _, img := range images {
		sourced := sourcedImage{Image: img}
		if img.Resolved {
			ref := ParseReference(img.Ref)
			sourced.Source, sourced.Official = imageSource(img.Ref)
			sourced.Tag, sourced.Digest = ref.Tag, ref.Digest
		}
		in.Images = append(in.Images, sourced)
	}
	return in
}

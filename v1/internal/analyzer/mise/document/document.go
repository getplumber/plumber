package document

import "github.com/getplumber/plumber/v1/internal/analyzer/mise/model"

type Document struct {
	Configs []*model.Config
	Unread  []UnreadFile
}

type UnreadFile struct {
	Path string
	Err  error
}

func (*Document) Problems() []string {
	return nil
}

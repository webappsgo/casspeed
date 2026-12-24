package server

import (
	"fmt"
	"io"
	"net/http"

	"github.com/casapps/casspeed/src/server/model"
)

func (s *Server) applyUserAvatarForm(r *http.Request, user *model.User) error {
	switch r.FormValue("type") {
	case "gravatar":
		user.AvatarType, user.AvatarURL = "gravatar", ""
	case "upload":
		file, _, err := r.FormFile("file")
		if err != nil {
			return fmt.Errorf("choose an avatar image to upload")
		}
		defer func() { _ = file.Close() }()
		data, err := io.ReadAll(io.LimitReader(file, maxAvatarBytes+1))
		if err != nil || len(data) == 0 || len(data) > maxAvatarBytes {
			return fmt.Errorf("avatar file must be no larger than 2 MB")
		}
		decoded, format, err := decodeAvatar(data)
		if err != nil || (format != "jpeg" && format != "png" && format != "gif" && format != "bmp" && format != "webp" && format != "ico") {
			return fmt.Errorf("avatar must be PNG, JPEG, GIF, BMP, WebP, or ICO")
		}
		bounds := decoded.Bounds()
		if bounds.Dx() < 64 || bounds.Dy() < 64 || bounds.Dx() > 8192 || bounds.Dy() > 8192 {
			return fmt.Errorf("avatar dimensions must be at least 64 pixels and within the safe limit")
		}
		if err := s.storeAvatar(user, decoded); err != nil {
			return fmt.Errorf("store uploaded avatar: %w", err)
		}
		user.AvatarType, user.AvatarURL = "upload", fmt.Sprintf("/uploads/avatars/user_%s_256.png", model.UserIDString(user.ID))
	default:
		return fmt.Errorf("choose Gravatar or upload")
	}
	return s.Store.UpdateUser(r.Context(), user)
}

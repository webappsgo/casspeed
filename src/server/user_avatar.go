package server

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/go-chi/chi/v5"
	"golang.org/x/image/bmp"
	"golang.org/x/image/webp"
)

const maxAvatarBytes = 2 << 20

var errAvatarDimensions = errors.New("avatar dimensions are outside the safe limit")

func init() {
	image.RegisterFormat("jpeg", "\xff\xd8", jpeg.Decode, jpeg.DecodeConfig)
	image.RegisterFormat("png", "\x89PNG\r\n\x1a\n", png.Decode, png.DecodeConfig)
	image.RegisterFormat("gif", "GIF8", gif.Decode, gif.DecodeConfig)
	image.RegisterFormat("bmp", "BM", bmp.Decode, bmp.DecodeConfig)
	image.RegisterFormat("webp", "RIFF????WEBP", webp.Decode, webp.DecodeConfig)
}

func (s *Server) handleUserAvatarAPI(w http.ResponseWriter, r *http.Request) {
	identity, err := s.dataRightsIdentity(r)
	if err != nil || identity == nil || identity.User == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	user := identity.User
	switch r.Method {
	case http.MethodGet:
		typeName := effectiveAvatarType(user)
		urls := avatarURLs(user, overlayRequestKind(r) == "tor")
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"type": typeName, "url": urls["256"], "urls": urls}})
	case http.MethodPatch:
		var input struct {
			Type string `json:"type"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		switch input.Type {
		case "gravatar":
			user.AvatarType, user.AvatarURL = "gravatar", ""
		default:
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"type": user.AvatarType, "url": avatarURLs(user, false)["256"], "urls": avatarURLs(user, false)}})
	case http.MethodDelete:
		user.AvatarType, user.AvatarURL = "gravatar", ""
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		urls := avatarURLs(user, overlayRequestKind(r) == "tor")
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"type": user.AvatarType, "url": urls["256"], "urls": urls}})
	case http.MethodPost:
		if r.Body == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxAvatarBytes+64*1024)
		if err := r.ParseMultipartForm(maxAvatarBytes); err != nil {
			writeUserJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusRequestEntityTooLarge)})
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		defer func() { _ = file.Close() }()
		data, err := io.ReadAll(io.LimitReader(file, maxAvatarBytes+1))
		if err != nil || len(data) == 0 || len(data) > maxAvatarBytes {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		decoded, format, err := decodeAvatar(data)
		if err != nil || (format != "jpeg" && format != "png" && format != "gif" && format != "bmp" && format != "webp" && format != "ico") {
			if errors.Is(err, errAvatarDimensions) {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
				return
			}
			writeUserJSON(w, http.StatusUnsupportedMediaType, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnsupportedMediaType)})
			return
		}
		bounds := decoded.Bounds()
		if bounds.Dx() < 64 || bounds.Dy() < 64 || bounds.Dx() > 8192 || bounds.Dy() > 8192 {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		if err := s.storeAvatar(user, decoded); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		user.AvatarType, user.AvatarURL = "upload", fmt.Sprintf("/uploads/avatars/user_%s_256.png", model.UserIDString(user.ID))
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		urls := map[string]string{}
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			urls[size] = fmt.Sprintf("/uploads/avatars/user_%s_%s.png", model.UserIDString(user.ID), size)
		}
		writeUserJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"type": "upload", "url": urls["256"], "urls": urls}})
	default:
		w.Header().Set("Allow", "GET, POST, PATCH, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func gravatarURL(email string, size int) string {
	hash := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email))))
	return fmt.Sprintf("https://www.gravatar.com/avatar/%s?s=%d&d=identicon", hex.EncodeToString(hash[:]), size)
}

func effectiveAvatarType(user *model.User) string {
	if user.AvatarType == "upload" || strings.HasPrefix(user.AvatarURL, "/uploads/avatars/") {
		return "upload"
	}
	return "gravatar"
}

func avatarURLs(user *model.User, tor bool) map[string]string {
	urls := make(map[string]string, 5)
	if tor {
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			urls[size] = "/static/img/default-avatar.svg"
		}
		return urls
	}
	switch effectiveAvatarType(user) {
	case "upload":
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			urls[size] = fmt.Sprintf("/uploads/avatars/user_%s_%s.png", model.UserIDString(user.ID), size)
		}
	default:
		for _, size := range []int{256, 128, 64, 32} {
			urls[strconv.Itoa(size)] = gravatarURL(user.Email, size)
		}
		urls["original"] = gravatarURL(user.Email, 1024)
	}
	return urls
}

func decodeAvatar(data []byte) (image.Image, string, error) {
	if len(data) >= 6 && binary.LittleEndian.Uint16(data[0:2]) == 0 && binary.LittleEndian.Uint16(data[2:4]) == 1 {
		payload, err := selectICOImage(data)
		if err != nil {
			return nil, "", err
		}
		if len(payload) >= 8 && bytes.Equal(payload[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
			img, _, err := decodeAvatarRaster(payload)
			return img, "ico", err
		}
		bitmap, err := icoBitmap(payload)
		if err != nil {
			return nil, "", err
		}
		img, _, err := decodeAvatarRaster(bitmap)
		return img, "ico", err
	}
	return decodeAvatarRaster(data)
}

func decodeAvatarRaster(data []byte) (image.Image, string, error) {
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}
	if config.Width < 1 || config.Height < 1 || config.Width > 8192 || config.Height > 8192 {
		return nil, "", errAvatarDimensions
	}
	decoded, decodedFormat, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, "", err
	}
	if decodedFormat != format {
		return nil, "", fmt.Errorf("avatar decoder format changed")
	}
	return decoded, format, nil
}

func selectICOImage(data []byte) ([]byte, error) {
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if count < 1 || count > 256 || 6+count*16 > len(data) {
		return nil, fmt.Errorf("invalid ICO directory")
	}
	selectedOffset, selectedSize, selectedArea := 0, 0, -1
	for index := range count {
		entry := data[6+index*16 : 6+(index+1)*16]
		width, height := int(entry[0]), int(entry[1])
		if width == 0 {
			width = 256
		}
		if height == 0 {
			height = 256
		}
		size := uint64(binary.LittleEndian.Uint32(entry[8:12]))
		offset := uint64(binary.LittleEndian.Uint32(entry[12:16]))
		if size == 0 || offset > uint64(len(data)) || size > uint64(len(data))-offset {
			continue
		}
		area := width * height
		if area > selectedArea {
			selectedArea = area
			selectedOffset, selectedSize = int(offset), int(size)
		}
	}
	if selectedArea < 0 {
		return nil, fmt.Errorf("ICO has no valid image entries")
	}
	return data[selectedOffset : selectedOffset+selectedSize], nil
}

func icoBitmap(data []byte) ([]byte, error) {
	if len(data) < 40 {
		return nil, fmt.Errorf("ICO bitmap header is incomplete")
	}
	headerSize := int(binary.LittleEndian.Uint32(data[0:4]))
	if headerSize < 40 || headerSize > len(data) {
		return nil, fmt.Errorf("ICO bitmap header size is invalid")
	}
	width := int32(binary.LittleEndian.Uint32(data[4:8]))
	doubledHeight := int32(binary.LittleEndian.Uint32(data[8:12]))
	if width < 1 || doubledHeight < 2 || doubledHeight%2 != 0 {
		return nil, fmt.Errorf("ICO bitmap dimensions are invalid")
	}
	height := doubledHeight / 2
	bitCount := binary.LittleEndian.Uint16(data[14:16])
	compression := binary.LittleEndian.Uint32(data[16:20])
	colorsUsed := binary.LittleEndian.Uint32(data[32:36])
	paletteCount := uint64(colorsUsed)
	if paletteCount == 0 && bitCount <= 8 {
		paletteCount = 1 << bitCount
	}
	maskBytes := uint64(0)
	if headerSize == 40 && compression == 3 {
		maskBytes = 12
	}
	pixelOffset := uint64(14+headerSize) + maskBytes + paletteCount*4
	if pixelOffset > uint64(14+len(data)) {
		return nil, fmt.Errorf("ICO bitmap palette is incomplete")
	}
	fileSize := uint64(14 + len(data))
	if fileSize > uint64(^uint32(0)) {
		return nil, fmt.Errorf("ICO bitmap is too large")
	}
	bitmap := make([]byte, 14+len(data))
	bitmap[0], bitmap[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(bitmap[2:6], uint32(fileSize))
	binary.LittleEndian.PutUint32(bitmap[10:14], uint32(pixelOffset))
	copy(bitmap[14:], data)
	binary.LittleEndian.PutUint32(bitmap[22:26], uint32(height))
	return bitmap, nil
}

func (s *Server) storeAvatar(user *model.User, source image.Image) error {
	directory := filepath.Join(s.DataDir, "uploads", "avatars")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	bounds := source.Bounds()
	side := bounds.Dx()
	if bounds.Dy() < side {
		side = bounds.Dy()
	}
	left := bounds.Min.X + (bounds.Dx()-side)/2
	top := bounds.Min.Y + (bounds.Dy()-side)/2
	originalSize := side
	if originalSize > 1024 {
		originalSize = 1024
	}
	original := image.NewRGBA(image.Rect(0, 0, originalSize, originalSize))
	for y := 0; y < originalSize; y++ {
		for x := 0; x < originalSize; x++ {
			original.Set(x, y, source.At(left+x*side/originalSize, top+y*side/originalSize))
		}
	}
	originalPath := filepath.Join(directory, fmt.Sprintf("user_%s_original.png", model.UserIDString(user.ID)))
	originalFile, err := os.OpenFile(originalPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	encodeErr := png.Encode(originalFile, original)
	closeErr := originalFile.Close()
	if encodeErr != nil {
		return encodeErr
	}
	if closeErr != nil {
		return closeErr
	}
	for _, size := range []int{256, 128, 64, 32} {
		canvas := image.NewRGBA(image.Rect(0, 0, size, size))
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				sx := left + x*side/size
				sy := top + y*side/size
				canvas.Set(x, y, source.At(sx, sy))
			}
		}
		path := filepath.Join(directory, fmt.Sprintf("user_%s_%d.png", model.UserIDString(user.ID), size))
		file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		encodeErr := png.Encode(file, canvas)
		closeErr := file.Close()
		if encodeErr != nil {
			return encodeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func (s *Server) handleAvatarFile(w http.ResponseWriter, r *http.Request) {
	if overlayRequestKind(r) == "tor" {
		content, err := staticFS.ReadFile("static/img/default-avatar.svg")
		if err != nil {
			writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, "default-avatar.svg", time.Time{}, bytes.NewReader(content))
		return
	}
	name := chi.URLParam(r, "avatar")
	if filepath.Base(name) != name || !strings.HasPrefix(name, "user_") || filepath.Ext(name) != ".png" {
		http.NotFound(w, r)
		return
	}
	stem := strings.TrimSuffix(strings.TrimPrefix(name, "user_"), ".png")
	separator := strings.LastIndexByte(stem, '_')
	if separator <= 0 {
		http.NotFound(w, r)
		return
	}
	ownerID, size := stem[:separator], stem[separator+1:]
	if size != "original" && size != "256" && size != "128" && size != "64" && size != "32" {
		http.NotFound(w, r)
		return
	}
	user, err := s.Store.GetUser(r.Context(), ownerID)
	if err != nil || user == nil {
		http.NotFound(w, r)
		return
	}
	if user.Visibility != "public" {
		identity, _ := s.resolvePageIdentity(r)
		if identity == nil || identity.User == nil || model.UserIDString(identity.User.ID) != ownerID {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	path := filepath.Join(s.DataDir, "uploads", "avatars", name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	content, err := os.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	digest := sha256.Sum256(content)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "image/png")
	http.ServeContent(w, r, name, info.ModTime(), bytes.NewReader(content))
}

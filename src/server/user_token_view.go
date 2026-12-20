package server

import (
	"sync"
	"time"
)

const userTokenViewCookie = "user_token_view"

type userTokenView struct {
	userID  string
	secret  string
	expires time.Time
}

var userTokenViews = struct {
	sync.Mutex
	items map[string]userTokenView
}{items: make(map[string]userTokenView)}

func storeUserTokenView(tokenID, userID, secret string, now time.Time) {
	userTokenViews.Lock()
	for id, item := range userTokenViews.items {
		if !item.expires.After(now) {
			delete(userTokenViews.items, id)
		}
	}
	expires := now.Add(time.Minute)
	userTokenViews.items[tokenID] = userTokenView{userID: userID, secret: secret, expires: expires}
	userTokenViews.Unlock()
	time.AfterFunc(time.Until(expires), func() {
		userTokenViews.Lock()
		defer userTokenViews.Unlock()
		if item, ok := userTokenViews.items[tokenID]; ok && item.expires.Equal(expires) {
			delete(userTokenViews.items, tokenID)
		}
	})
}

func consumeUserTokenView(tokenID, userID string, now time.Time) string {
	userTokenViews.Lock()
	defer userTokenViews.Unlock()
	item, ok := userTokenViews.items[tokenID]
	if !ok {
		return ""
	}
	if !item.expires.After(now) {
		delete(userTokenViews.items, tokenID)
		return ""
	}
	if item.userID != userID {
		return ""
	}
	delete(userTokenViews.items, tokenID)
	return item.secret
}

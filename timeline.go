package xwire

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Tweet is one post of a timeline, with its text ready to show: entities
// decoded, t.co links expanded, and the links X adds for media and for the
// quoted post removed.
type Tweet struct {
	ID        string
	Author    User
	CreatedAt time.Time
	Text      string
	RawText   string // as X sends it, with t.co links and HTML entities
	Lang      string
	Source    string // the app it was posted with
	Sensitive bool
	Hashtags  []string
	Media     []Media

	Likes, Reposts, Replies, Quotes, Bookmarks, Views int

	ReplyToID     string
	ReplyToUserID string
	QuotedID      string // set even when X withholds the quoted post
	Quoted        *Tweet
	Retweeted     *Tweet
}

// URL is the address of the post on x.com.
func (t *Tweet) URL() string {
	who := t.Author.Handle
	if who == "" {
		who = "i"
	}
	return "https://x.com/" + who + "/status/" + t.ID
}

type User struct {
	ID       string
	Handle   string
	Name     string
	Bio      string
	Avatar   string // the original size
	Banner   string // 1500x500; another size replaces the last path element
	PinnedID string

	Location  string
	Website   string
	CreatedAt time.Time

	Followers, Following, Posts, MediaPosts int

	Verified     bool // by X
	BlueVerified bool // by subscription
	Protected    bool
}

type MediaKind string

const (
	Photo MediaKind = "photo"
	Video MediaKind = "video"
	GIF   MediaKind = "animated_gif"
)

type Media struct {
	ID, Key       string
	Kind          MediaKind
	Image         string // the photo, or the poster of a video
	Alt           string
	Width, Height int
	Duration      time.Duration
	Variants      []Variant // mp4 files, best first
	Playlist      string    // the HLS playlist of a video
}

// Variant is one encoding of a video. Width and Height are 0 when its URL
// doesn't tell them.
type Variant struct {
	URL           string
	Bitrate       int
	Width, Height int
}

// Raw shapes. Accounts come in two: the older has everything under legacy.

type rawURL struct {
	URL      string `json:"url"`
	Expanded string `json:"expanded_url"`
}

type rawUser struct {
	Typename string `json:"__typename"`
	RestID   string `json:"rest_id"`
	Reason   string `json:"reason"`
	Message  string `json:"message"`
	Core     struct {
		Name       string `json:"name"`
		ScreenName string `json:"screen_name"`
		CreatedAt  string `json:"created_at"`
	} `json:"core"`
	Blue     bool `json:"is_blue_verified"`
	Location struct {
		Location string `json:"location"`
	} `json:"location"`
	Privacy struct {
		Protected bool `json:"protected"`
	} `json:"privacy"`
	Verification struct {
		Verified bool `json:"verified"`
	} `json:"verification"`
	Relationships struct {
		Followers int `json:"followers"`
		Following int `json:"following"`
	} `json:"relationship_counts"`
	Counts struct {
		Tweets      int `json:"tweets"`
		MediaTweets int `json:"media_tweets"`
	} `json:"tweet_counts"`
	Website struct {
		URL string `json:"url"`
	} `json:"website"`
	Avatar struct {
		ImageURL string `json:"image_url"`
	} `json:"avatar"`
	Banner struct {
		ImageURL string `json:"image_url"`
	} `json:"banner"`
	ProfileBio struct {
		Description string `json:"description"`
		Entities    struct {
			Description struct {
				URLs []rawURL `json:"urls"`
			} `json:"description"`
		} `json:"entities"`
	} `json:"profile_bio"`
	PinnedItems struct {
		TweetIDs []string `json:"tweet_ids_str"`
	} `json:"pinned_items"`
	Legacy struct {
		Name        string   `json:"name"`
		ScreenName  string   `json:"screen_name"`
		Description string   `json:"description"`
		Avatar      string   `json:"profile_image_url_https"`
		Banner      string   `json:"profile_banner_url"`
		Pinned      []string `json:"pinned_tweet_ids_str"`
		Location    string   `json:"location"`
		URL         string   `json:"url"`
		CreatedAt   string   `json:"created_at"`
		Followers   int      `json:"followers_count"`
		Friends     int      `json:"friends_count"`
		Statuses    int      `json:"statuses_count"`
		Media       int      `json:"media_count"`
		Protected   bool     `json:"protected"`
		Verified    bool     `json:"verified"`
		Entities    struct {
			URL struct {
				URLs []rawURL `json:"urls"`
			} `json:"url"`
			Description struct {
				URLs []rawURL `json:"urls"`
			} `json:"description"`
		} `json:"entities"`
	} `json:"legacy"`
}

func (u *rawUser) user() User {
	if u == nil {
		return User{}
	}
	bio := first(u.ProfileBio.Description, u.Legacy.Description)
	for _, l := range append(u.ProfileBio.Entities.Description.URLs, u.Legacy.Entities.Description.URLs...) {
		if l.URL != "" && l.Expanded != "" {
			bio = strings.ReplaceAll(bio, l.URL, l.Expanded)
		}
	}
	out := User{
		ID:     u.RestID,
		Handle: first(u.Core.ScreenName, u.Legacy.ScreenName),
		Name:   html.UnescapeString(first(u.Core.Name, u.Legacy.Name)),
		Bio:    html.UnescapeString(bio),
		// The original picture is the one without a size suffix.
		Avatar: strings.Replace(first(u.Avatar.ImageURL, u.Legacy.Avatar), "_normal.", ".", 1),
		Banner: first(u.Banner.ImageURL, u.Legacy.Banner),
	}
	out.Location = html.UnescapeString(first(u.Location.Location, u.Legacy.Location))
	out.Website = u.Website.URL
	if urls := u.Legacy.Entities.URL.URLs; out.Website == "" && len(urls) > 0 {
		out.Website = urls[0].Expanded
	}
	out.Website = first(out.Website, u.Legacy.URL)
	out.CreatedAt, _ = time.Parse(time.RubyDate, first(u.Core.CreatedAt, u.Legacy.CreatedAt))
	out.Followers = max(u.Relationships.Followers, u.Legacy.Followers)
	out.Following = max(u.Relationships.Following, u.Legacy.Friends)
	out.Posts = max(u.Counts.Tweets, u.Legacy.Statuses)
	out.MediaPosts = max(u.Counts.MediaTweets, u.Legacy.Media)
	out.Verified = u.Verification.Verified || u.Legacy.Verified
	out.BlueVerified = u.Blue
	out.Protected = u.Privacy.Protected || u.Legacy.Protected
	if out.Banner != "" {
		out.Banner += "/1500x500"
	}
	if pins := append(u.PinnedItems.TweetIDs, u.Legacy.Pinned...); len(pins) > 0 {
		out.PinnedID = pins[0]
	}
	return out
}

type rawEntities struct {
	URLs  []rawURL `json:"urls"`
	Media []struct {
		URL string `json:"url"`
	} `json:"media"`
	Hashtags []struct {
		Text string `json:"text"`
	} `json:"hashtags"`
}

type rawTweet struct {
	RestID string    `json:"rest_id"`
	Tweet  *rawTweet `json:"tweet"` // TweetWithVisibilityResults
	Source string    `json:"source"`
	Views  struct {
		Count string `json:"count"`
	} `json:"views"`
	Core struct {
		UserResults struct {
			Result *rawUser `json:"result"`
		} `json:"user_results"`
	} `json:"core"`
	NoteTweet struct {
		Results struct {
			Result struct {
				Text     string      `json:"text"`
				Entities rawEntities `json:"entity_set"`
			} `json:"result"`
		} `json:"note_tweet_results"`
	} `json:"note_tweet"`
	Quoted struct {
		Result *rawTweet `json:"result"`
	} `json:"quoted_status_result"`
	Legacy *struct {
		ID              string      `json:"id_str"`
		FullText        string      `json:"full_text"`
		CreatedAt       string      `json:"created_at"`
		Lang            string      `json:"lang"`
		Sensitive       bool        `json:"possibly_sensitive"`
		Likes           int         `json:"favorite_count"`
		Reposts         int         `json:"retweet_count"`
		Replies         int         `json:"reply_count"`
		Quotes          int         `json:"quote_count"`
		Bookmarks       int         `json:"bookmark_count"`
		ReplyToID       string      `json:"in_reply_to_status_id_str"`
		ReplyToUserID   string      `json:"in_reply_to_user_id_str"`
		QuotedID        string      `json:"quoted_status_id_str"`
		QuotedPermalink rawURL      `json:"quoted_status_permalink"`
		Entities        rawEntities `json:"entities"`
		Retweeted       struct {
			Result *rawTweet `json:"result"`
		} `json:"retweeted_status_result"`
		Extended struct {
			Media []struct {
				ID       string `json:"id_str"`
				Key      string `json:"media_key"`
				Type     string `json:"type"`
				URL      string `json:"url"`
				Image    string `json:"media_url_https"`
				Alt      string `json:"ext_alt_text"`
				Original struct {
					Width  int `json:"width"`
					Height int `json:"height"`
				} `json:"original_info"`
				Video struct {
					DurationMS int64 `json:"duration_millis"`
					Variants   []struct {
						ContentType string `json:"content_type"`
						URL         string `json:"url"`
						Bitrate     int    `json:"bitrate"`
					} `json:"variants"`
				} `json:"video_info"`
			} `json:"media"`
		} `json:"extended_entities"`
	} `json:"legacy"`
}

var (
	reTag  = regexp.MustCompile(`<[^>]*>`)
	reSize = regexp.MustCompile(`/(\d+)x(\d+)/`)
)

// tweet converts a raw post; it returns nil for a tombstone or a withheld one.
func (r *rawTweet) tweet() *Tweet {
	for r != nil && r.Tweet != nil && r.Legacy == nil {
		r = r.Tweet
	}
	if r == nil || r.Legacy == nil {
		return nil
	}
	l := r.Legacy
	t := &Tweet{
		ID:            first(l.ID, r.RestID),
		Author:        r.Core.UserResults.Result.user(),
		Lang:          l.Lang,
		ReplyToID:     l.ReplyToID,
		ReplyToUserID: l.ReplyToUserID,
		QuotedID:      l.QuotedID,
		Quoted:        r.Quoted.Result.tweet(),
		Retweeted:     l.Retweeted.Result.tweet(),
		Source:        html.UnescapeString(reTag.ReplaceAllString(r.Source, "")),
		Sensitive:     l.Sensitive,
		Likes:         l.Likes, Reposts: l.Reposts, Replies: l.Replies, Quotes: l.Quotes, Bookmarks: l.Bookmarks,
	}
	t.Views, _ = strconv.Atoi(r.Views.Count)
	for _, h := range l.Entities.Hashtags {
		t.Hashtags = append(t.Hashtags, h.Text)
	}
	t.CreatedAt, _ = time.Parse(time.RubyDate, l.CreatedAt)

	text, urls := l.FullText, l.Entities.URLs
	if note := r.NoteTweet.Results.Result; note.Text != "" { // over 280 characters
		text, urls = note.Text, append(urls, note.Entities.URLs...)
	}
	t.RawText = text
	var drop []string
	for _, m := range l.Entities.Media {
		drop = append(drop, m.URL)
	}
	for _, m := range l.Extended.Media {
		drop = append(drop, m.URL)
		media := Media{
			ID: m.ID, Key: m.Key, Kind: MediaKind(m.Type), Image: m.Image, Alt: html.UnescapeString(m.Alt),
			Width: m.Original.Width, Height: m.Original.Height,
			Duration: time.Duration(m.Video.DurationMS) * time.Millisecond,
		}
		for _, v := range m.Video.Variants {
			link, _, _ := strings.Cut(v.URL, "?tag=")
			if v.ContentType != "video/mp4" {
				media.Playlist = link
				continue
			}
			one := Variant{URL: link, Bitrate: v.Bitrate}
			if size := reSize.FindStringSubmatch(link); size != nil {
				one.Width, _ = strconv.Atoi(size[1])
				one.Height, _ = strconv.Atoi(size[2])
			}
			media.Variants = append(media.Variants, one)
		}
		sort.SliceStable(media.Variants, func(i, j int) bool {
			return media.Variants[i].Bitrate > media.Variants[j].Bitrate
		})
		t.Media = append(t.Media, media)
	}
	if l.QuotedID != "" {
		drop = append(drop, l.QuotedPermalink.URL)
		for _, u := range urls {
			if isStatusURL(u.Expanded, l.QuotedID) {
				drop = append(drop, u.URL)
			}
		}
	}
	for _, d := range drop {
		if d != "" {
			text = strings.ReplaceAll(text, d, "")
		}
	}
	for _, u := range urls {
		if u.URL != "" && u.Expanded != "" {
			text = strings.ReplaceAll(text, u.URL, u.Expanded)
		}
	}
	t.Text = strings.TrimSpace(html.UnescapeString(text))
	return t
}

func isStatusURL(u, id string) bool {
	_, rest, ok := strings.Cut(u, "/status/")
	if !ok || !(strings.Contains(u, "//x.com/") || strings.Contains(u, "//twitter.com/")) {
		return false
	}
	rest, _, _ = strings.Cut(rest, "?")
	rest, _, _ = strings.Cut(rest, "/")
	return rest == id
}

type rawContent struct {
	TweetResults struct {
		Result json.RawMessage `json:"result"`
	} `json:"tweet_results"`
	Promoted json.RawMessage `json:"promotedMetadata"`
}

type rawItem struct {
	EntryID string `json:"entryId"`
	Item    struct {
		Content *rawContent `json:"itemContent"`
	} `json:"item"`
}

type rawEntry struct {
	EntryID string `json:"entryId"`
	Content struct {
		CursorType string      `json:"cursorType"`
		Value      string      `json:"value"`
		Content    *rawContent `json:"itemContent"`
		Items      []rawItem   `json:"items"`
	} `json:"content"`
}

type rawTimeline struct {
	Timeline struct {
		Instructions []struct {
			Entries []rawEntry `json:"entries"`
			Entry   *rawEntry  `json:"entry"`
			Items   []rawItem  `json:"moduleItems"`
		} `json:"instructions"`
	} `json:"timeline"`
}

// Page is one page of a timeline and the cursor of the next, "" at the end.
type Page struct {
	Tweets []*Tweet
	Next   string
}

func parseTimeline(body []byte) (*Page, error) {
	var resp struct {
		Data struct {
			User struct {
				Result struct {
					Timeline   rawTimeline `json:"timeline"`
					TimelineV2 rawTimeline `json:"timeline_v2"`
				} `json:"result"`
			} `json:"user"`
			Bookmarks rawTimeline `json:"bookmark_timeline_v2"`
		} `json:"data"`
		Errors apiErrors `json:"errors"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("X returned invalid JSON: %w", err)
	}
	instructions := resp.Data.User.Result.Timeline.Timeline.Instructions
	if instructions == nil {
		instructions = resp.Data.User.Result.TimelineV2.Timeline.Instructions
	}
	if instructions == nil {
		instructions = resp.Data.Bookmarks.Timeline.Instructions
	}
	if len(instructions) == 0 {
		if err := resp.Errors.err(); err != nil {
			return nil, err
		}
	}
	if instructions == nil {
		// Never report this as an empty timeline: nothing was read.
		return nil, ErrNoTimeline
	}
	page := &Page{}
	seen := map[string]bool{}
	add := func(id string, c *rawContent) {
		if c == nil || len(c.TweetResults.Result) == 0 || strings.HasPrefix(id, "promoted-") ||
			len(c.Promoted) > 0 && string(c.Promoted) != "null" {
			return
		}
		var r rawTweet
		if json.Unmarshal(c.TweetResults.Result, &r) != nil {
			return
		}
		if t := r.tweet(); t != nil && !seen[t.ID] {
			seen[t.ID] = true
			page.Tweets = append(page.Tweets, t)
		}
	}
	entry := func(e *rawEntry) {
		switch {
		case e.Content.CursorType == "Bottom" || strings.HasPrefix(e.EntryID, "cursor-bottom-"):
			page.Next = e.Content.Value
		case e.Content.Content != nil:
			add(e.EntryID, e.Content.Content)
		default:
			for _, it := range e.Content.Items {
				add(it.EntryID, it.Item.Content)
			}
		}
	}
	for _, in := range instructions {
		for i := range in.Entries {
			entry(&in.Entries[i])
		}
		if in.Entry != nil {
			entry(in.Entry)
		}
		for _, it := range in.Items {
			add(it.EntryID, it.Item.Content)
		}
	}
	return page, nil
}

// User looks up an account by its handle.
func (c *Client) User(ctx context.Context, handle string) (*User, error) {
	return c.user(ctx, handle, "UserByScreenName", map[string]any{"screen_name": handle, "withGrokTranslatedBio": false})
}

// UserByID looks up an account by its ID, which stays when the handle changes.
func (c *Client) UserByID(ctx context.Context, id string) (*User, error) {
	return c.user(ctx, id, "UserByRestId", map[string]any{"userId": id, "withGrokTranslatedBio": false})
}

func (c *Client) user(ctx context.Context, who, op string, vars map[string]any) (*User, error) {
	var out *User
	err := c.query(ctx, op, "", vars, userFeatures, map[string]bool{"withAuxiliaryUserLabels": true}, false, func(body []byte) (err error) {
		out, err = parseUser(who, body)
		return err
	})
	return out, err
}

func parseUser(who string, body []byte) (*User, error) {
	var resp struct {
		Data struct {
			User struct {
				Result *rawUser `json:"result"`
			} `json:"user"`
		} `json:"data"`
		Errors apiErrors `json:"errors"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("X returned invalid JSON: %w", err)
	}
	r := resp.Data.User.Result
	switch {
	case r == nil && len(resp.Errors) > 0:
		return nil, resp.Errors.err()
	case r != nil && r.Typename == "UserUnavailable":
		if strings.Contains(strings.ToLower(r.Reason+" "+r.Message), "suspend") {
			return nil, &UnavailableError{Account: who, Reason: "suspended"}
		}
		return nil, &UnavailableError{Account: who, Reason: "unavailable"}
	case r == nil || r.RestID == "":
		return nil, &UnavailableError{Account: who, Reason: "not found"}
	}
	u := r.user()
	return &u, nil
}

// Tab is a tab of an account's profile.
type Tab string

const (
	PostsTab   Tab = "UserTweets"           // with reposts
	RepliesTab Tab = "UserTweetsAndReplies" // with the posts replied to
	MediaTab   Tab = "UserMedia"            // without reposts
	LikesTab   Tab = "Likes"                // X shows them to the account itself only
)

// Tweets reads a page of an account's posts, newest first.
func (c *Client) Tweets(ctx context.Context, userID, cursor string) (*Page, error) {
	return c.Timeline(ctx, PostsTab, userID, 40, cursor)
}

// Timeline reads a page of a tab. X takes count, at most 100, as a hint.
// Likes are read with the first token.
func (c *Client) Timeline(ctx context.Context, tab Tab, userID string, count int, cursor string) (*Page, error) {
	vars := map[string]any{"userId": userID, "includePromotedContent": false, "withVoice": true}
	switch tab {
	case PostsTab:
		vars["withQuickPromoteEligibilityTweetFields"] = true
	case RepliesTab:
		vars["withCommunity"] = true
	case MediaTab, LikesTab:
		vars["withClientEventToken"] = false
		vars["withBirdwatchNotes"] = false
	default:
		return nil, fmt.Errorf("unknown tab %q", tab)
	}
	return c.timeline(ctx, string(tab), vars, count, cursor, tab == LikesTab)
}

// Bookmarks reads a page of the bookmarks of the first token's account.
func (c *Client) Bookmarks(ctx context.Context, count int, cursor string) (*Page, error) {
	return c.timeline(ctx, "Bookmarks", map[string]any{"includePromotedContent": false}, count, cursor, true)
}

func (c *Client) timeline(ctx context.Context, op string, vars map[string]any, count int, cursor string, first bool) (*Page, error) {
	vars["count"] = min(max(count, 1), 100)
	if cursor != "" {
		vars["cursor"] = cursor
	}
	var page *Page
	err := c.query(ctx, op, fmt.Sprint(op, " ", vars["userId"]), vars, timelineFeatures, map[string]bool{"withArticlePlainText": false}, first, func(body []byte) (err error) {
		page, err = parseTimeline(body)
		return err
	})
	if err != nil {
		return nil, err
	}
	if page.Next == cursor || len(page.Tweets) == 0 {
		page.Next = ""
	}
	return page, nil
}

// IDLess orders post IDs, which grow with time.
func IDLess(a, b string) bool {
	x, _ := strconv.ParseUint(a, 10, 64)
	y, _ := strconv.ParseUint(b, 10, 64)
	return x < y
}

func first(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

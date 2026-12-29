package xwire

import (
	"errors"
	"testing"
)

const page = `{"data":{"user":{"result":{"timeline":{"timeline":{"instructions":[{"entries":[
{"entryId":"tweet-10","content":{"itemContent":{"tweet_results":{"result":{"__typename":"TweetWithVisibilityResults","tweet":{
 "rest_id":"10","core":{"user_results":{"result":{"rest_id":"1","core":{"name":"Me","screen_name":"me"}}}},
 "quoted_status_result":{"result":{"rest_id":"9","core":{"user_results":{"result":{"rest_id":"2","core":{"name":"You","screen_name":"you"}}}},
  "legacy":{"id_str":"9","full_text":"theirs https://t.co/ph","entities":{"media":[{"url":"https://t.co/ph"}]},
  "extended_entities":{"media":[{"type":"photo","url":"https://t.co/ph","media_url_https":"https://pbs/a.jpg","original_info":{"width":4,"height":3}}]}}}},
 "legacy":{"id_str":"10","created_at":"Tue Dec 29 07:05:24 +0000 2026","full_text":"a &amp; b https://t.co/l https://t.co/q https://t.co/m","lang":"zh",
  "quoted_status_id_str":"9","entities":{"urls":[{"url":"https://t.co/l","expanded_url":"https://go.dev/"},{"url":"https://t.co/q","expanded_url":"https://twitter.com/you/status/9"}],"media":[{"url":"https://t.co/m"}]},
  "extended_entities":{"media":[{"type":"video","url":"https://t.co/m","video_info":{"duration_millis":1500,"variants":[{"content_type":"application/x-mpegURL","url":"m3u8"},{"content_type":"video/mp4","url":"lo","bitrate":1},{"content_type":"video/mp4","url":"hi","bitrate":9}]}}]}}}}}}}},
{"entryId":"promoted-1","content":{"itemContent":{"tweet_results":{"result":{"rest_id":"5","legacy":{"id_str":"5"}}}}}},
{"entryId":"profile-conversation-1","content":{"items":[{"entryId":"a","item":{"itemContent":{"tweet_results":{"result":{"rest_id":"8","legacy":{"id_str":"8","full_text":"x","in_reply_to_status_id_str":"7"}}}}}}]}},
{"entryId":"cursor-bottom-0","content":{"cursorType":"Bottom","value":"NEXT"}}]}]}}}}}}`

func TestParseTimeline(t *testing.T) {
	p, err := parseTimeline([]byte(page))
	if err != nil || len(p.Tweets) != 2 || p.Next != "NEXT" {
		t.Fatalf("%+v %v", p, err)
	}
	a := p.Tweets[0]
	if a.Text != "a & b https://go.dev/" || a.Lang != "zh" || a.CreatedAt.Year() != 2026 || a.Author.Handle != "me" {
		t.Errorf("%+v", a)
	}
	if a.Media[0].Playlist != "m3u8" || a.Media[0].Variants[0].URL != "hi" || len(a.Media[0].Variants) != 2 {
		t.Errorf("%+v", a.Media)
	}
	if a.Quoted == nil || a.Quoted.Text != "theirs" || a.Quoted.Media[0].Width != 4 || a.Quoted.Author.Handle != "you" {
		t.Errorf("%+v", a.Quoted)
	}
	if p.Tweets[1].ReplyToID != "7" {
		t.Errorf("%+v", p.Tweets[1])
	}
}

// A refused request must never look like an account without posts.
func TestParseTimelineErrors(t *testing.T) {
	if _, err := parseTimeline([]byte(`{"errors":[{"code":32,"message":"Could not authenticate you"}]}`)); !errors.Is(err, ErrAuth) {
		t.Error(err)
	}
	if _, err := parseTimeline([]byte(`{"data":{"user":{}}}`)); err == nil {
		t.Error("an unknown shape was accepted")
	}
}

// An account without posts is no error.
func TestParseEmptyTimeline(t *testing.T) {
	p, err := parseTimeline([]byte(`{"data":{"user":{"result":{"timeline_v2":{"timeline":{"instructions":[]}}}}}}`))
	if err != nil || len(p.Tweets) != 0 {
		t.Errorf("%+v %v", p, err)
	}
}

// The media tab: a pinned post, a grid module, a tombstone, a repost, an ad.
const mediaPage = `{"data":{"user":{"result":{"__typename":"User","timeline":{"timeline":{"instructions":[
 {"type":"TimelineClearCache"},
 {"type":"TimelinePinEntry","entry":{"entryId":"tweet-1","content":{"entryType":"TimelineTimelineItem","itemContent":{"itemType":"TimelineTweet","tweet_results":{"result":{
   "__typename":"Tweet","rest_id":"1","source":"<a href=\"https://mobile.twitter.com\">Twitter Web App</a>",
   "core":{"user_results":{"result":{"__typename":"User","rest_id":"42","is_blue_verified":true,"core":{"name":"Alice","screen_name":"alice","created_at":"Mon Jan 01 00:00:00 +0000 2018"},"avatar":{"image_url":"https://pbs.twimg.com/profile_images/9/a_normal.jpg"},"legacy":{}}}},
   "views":{"count":"1234"},
   "legacy":{"id_str":"1","full_text":"pinned &amp; photo","created_at":"Tue Nov 10 11:43:42 +0000 2026","favorite_count":5,"retweet_count":1,"bookmark_count":2,
     "entities":{"hashtags":[{"text":"art"}]},
     "extended_entities":{"media":[{"id_str":"100","media_key":"3_100","type":"photo","media_url_https":"https://pbs.twimg.com/media/ABC.jpg",
       "original_info":{"width":2048,"height":1536},"sizes":{"large":{"w":2048,"h":1536,"resize":"fit"},"small":{"w":680,"h":510,"resize":"fit"}}}]}}}}}}}},
 {"type":"TimelineAddEntries","entries":[
  {"entryId":"profile-grid-0","content":{"entryType":"TimelineTimelineModule","items":[
   {"entryId":"profile-grid-0-tweet-2","item":{"itemContent":{"itemType":"TimelineTweet","tweet_results":{"result":{
     "__typename":"TweetWithVisibilityResults","tweet":{"rest_id":"2",
     "core":{"user_results":{"result":{"rest_id":"42","legacy":{"name":"Alice","screen_name":"alice"}}}},
     "legacy":{"id_str":"2","full_text":"a video","created_at":"Mon Nov 09 10:00:00 +0000 2026",
       "extended_entities":{"media":[{"id_str":"200","media_key":"7_200","type":"video","media_url_https":"https://pbs.twimg.com/ext_tw_video_thumb/200/pu/img/T.jpg",
         "original_info":{"width":1280,"height":720},
         "video_info":{"aspect_ratio":[16,9],"duration_millis":5000,"variants":[
           {"content_type":"application/x-mpegURL","url":"https://video.twimg.com/ext_tw_video/200/pu/pl/x.m3u8?tag=12"},
           {"content_type":"video/mp4","bitrate":832000,"url":"https://video.twimg.com/ext_tw_video/200/pu/vid/avc1/640x360/s.mp4?tag=12"},
           {"content_type":"video/mp4","bitrate":2176000,"url":"https://video.twimg.com/ext_tw_video/200/pu/vid/avc1/1280x720/l.mp4?tag=12"}]}}]}}}}}}}},
   {"entryId":"profile-grid-0-tweet-3","item":{"itemContent":{"itemType":"TimelineTweet","tweet_results":{"result":{"__typename":"TweetTombstone"}}}}}]}},
  {"entryId":"tweet-4","content":{"entryType":"TimelineTimelineItem","itemContent":{"itemType":"TimelineTweet","tweet_results":{"result":{
    "__typename":"Tweet","rest_id":"4",
    "core":{"user_results":{"result":{"rest_id":"42","core":{"screen_name":"alice","name":"Alice"}}}},
    "legacy":{"id_str":"4","full_text":"RT @bob: gif","created_at":"Sun Nov 08 10:00:00 +0000 2026",
      "retweeted_status_result":{"result":{"__typename":"Tweet","rest_id":"5",
        "core":{"user_results":{"result":{"rest_id":"7","core":{"screen_name":"bob","name":"Bob"}}}},
        "note_tweet":{"note_tweet_results":{"result":{"text":"a long gif post"}}},
        "legacy":{"id_str":"5","full_text":"gif","created_at":"Sat Nov 07 10:00:00 +0000 2026",
          "extended_entities":{"media":[{"id_str":"500","type":"animated_gif","media_url_https":"https://pbs.twimg.com/tweet_video_thumb/G.jpg",
            "video_info":{"variants":[{"content_type":"video/mp4","bitrate":0,"url":"https://video.twimg.com/tweet_video/G.mp4"}]}}]}}}}}}}}}},
  {"entryId":"promoted-tweet-9","content":{"entryType":"TimelineTimelineItem","itemContent":{"itemType":"TimelineTweet","promotedMetadata":{"advertiser_results":{}},"tweet_results":{"result":{"rest_id":"9","legacy":{"id_str":"9","full_text":"ad"}}}}}},
  {"entryId":"cursor-top-1","content":{"entryType":"TimelineTimelineCursor","cursorType":"Top","value":"TOP"}},
  {"entryId":"cursor-bottom-1","content":{"entryType":"TimelineTimelineCursor","cursorType":"Bottom","value":"NEXT"}}]}]}}}}}}`

func TestParseMediaTab(t *testing.T) {
	p, err := parseTimeline([]byte(mediaPage))
	if err != nil || len(p.Tweets) != 3 || p.Next != "NEXT" {
		t.Fatalf("%+v %v", p, err)
	}
	pin, video, repost := p.Tweets[0], p.Tweets[1], p.Tweets[2]
	if pin.Text != "pinned & photo" || pin.RawText != "pinned &amp; photo" || pin.Source != "Twitter Web App" ||
		pin.Views != 1234 || pin.Likes != 5 || pin.Reposts != 1 || pin.Bookmarks != 2 ||
		len(pin.Hashtags) != 1 || !pin.Author.BlueVerified || pin.Media[0].Key != "3_100" {
		t.Errorf("%+v", pin)
	}
	m := video.Media[0]
	if v := m.Variants[0]; v.Height != 720 || v.Width != 1280 || v.URL != "https://video.twimg.com/ext_tw_video/200/pu/vid/avc1/1280x720/l.mp4" {
		t.Errorf("%+v", m)
	}
	if repost.ID != "4" || repost.Retweeted == nil || repost.Retweeted.Text != "a long gif post" || repost.Retweeted.Media[0].Kind != GIF {
		t.Errorf("%+v", repost)
	}
}

func TestParseUser(t *testing.T) {
	u, err := parseUser("a", []byte(`{"data":{"user":{"result":{"rest_id":"42","is_blue_verified":true,
	 "core":{"screen_name":"alice","name":"A &amp; B","created_at":"Mon Jan 01 00:00:00 +0000 2018"},
	 "avatar":{"image_url":"https://pbs/9/a_normal.jpg"},"relationship_counts":{"followers":92},"website":{"url":"https://example.com"},
	 "legacy":{"media_count":3,"profile_banner_url":"https://pbs/b/1","protected":true}}}}}`))
	if err != nil || u.Handle != "alice" || u.Name != "A & B" || u.Avatar != "https://pbs/9/a.jpg" || u.Banner != "https://pbs/b/1/1500x500" ||
		u.Followers != 92 || u.MediaPosts != 3 || !u.Protected || !u.BlueVerified || u.Website != "https://example.com" || u.CreatedAt.Year() != 2018 {
		t.Errorf("%+v %v", u, err)
	}
	_, err = parseUser("a", []byte(`{"data":{"user":{"result":{"__typename":"UserUnavailable","reason":"Suspended"}}}}`))
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, err = parseUser("a", []byte(`{"data":{}}`)); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

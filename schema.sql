CREATE TABLE IF NOT EXISTS users (
  roblox_id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  display_name TEXT NOT NULL,
  avatar_url TEXT,
  balance INTEGER NOT NULL DEFAULT 0 CHECK(balance >= 0),
  is_blocked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);


CREATE TABLE IF NOT EXISTS user_profiles (
  roblox_id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  bio TEXT NOT NULL DEFAULT '',
  theme TEXT NOT NULL DEFAULT 'emerald',
  background TEXT NOT NULL DEFAULT 'aurora',
  music_title TEXT NOT NULL DEFAULT '',
  music_url TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS profile_audio (
  roblox_id TEXT PRIMARY KEY,
  content_type TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  audio_data BLOB NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_favorites (
  user_id TEXT NOT NULL,
  listing_id INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY(user_id, listing_id),
  FOREIGN KEY(user_id) REFERENCES users(roblox_id) ON DELETE CASCADE,
  FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_favorites_user ON user_favorites(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS property_images (
  photo_key TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  content_type TEXT NOT NULL,
  image_data BLOB NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(owner_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_property_images_owner ON property_images(owner_id, created_at DESC);

CREATE TABLE IF NOT EXISTS account_recovery_challenges (
  roblox_id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS local_accounts (
  roblox_id TEXT PRIMARY KEY,
  username_key TEXT NOT NULL UNIQUE,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  roblox_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS oauth_states (
  state_hash TEXT PRIMARY KEY,
  code_verifier TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS listings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id TEXT,
  title TEXT NOT NULL,
  property_type TEXT NOT NULL,
  district TEXT NOT NULL,
  price INTEGER NOT NULL CHECK(price > 0),
  area INTEGER NOT NULL DEFAULT 0,
  rooms INTEGER NOT NULL DEFAULT 0,
  description TEXT NOT NULL DEFAULT '',
  photo_key TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','available','sold','rejected','removed')),
  sold_to TEXT,
  sold_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(owner_id) REFERENCES users(roblox_id),
  FOREIGN KEY(sold_to) REFERENCES users(roblox_id)
);
CREATE INDEX IF NOT EXISTS idx_listings_status_created ON listings(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_listings_owner ON listings(owner_id, created_at DESC);

CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  listing_id INTEGER NOT NULL UNIQUE,
  buyer_id TEXT NOT NULL,
  seller_id TEXT,
  amount INTEGER NOT NULL CHECK(amount > 0),
  purchase_token TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(listing_id) REFERENCES listings(id),
  FOREIGN KEY(buyer_id) REFERENCES users(roblox_id),
  FOREIGN KEY(seller_id) REFERENCES users(roblox_id)
);

CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  roblox_id TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'message',
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  is_read INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(roblox_id, is_read, created_at DESC);

CREATE TABLE IF NOT EXISTS money_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  delta INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(admin_id) REFERENCES users(roblox_id),
  FOREIGN KEY(target_id) REFERENCES users(roblox_id)
);

-- These triggers make a purchase atomic: balance checks, payment, sale status,
-- seller proceeds, and both notifications happen in the same database transaction.
CREATE TRIGGER IF NOT EXISTS protect_transaction_before_insert
BEFORE INSERT ON transactions
BEGIN
  SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM users WHERE roblox_id = NEW.buyer_id)
    THEN RAISE(ABORT, 'BUYER_NOT_FOUND') END;
  SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM listings WHERE id = NEW.listing_id AND status = 'available')
    THEN RAISE(ABORT, 'LISTING_UNAVAILABLE') END;
  SELECT CASE WHEN NEW.amount != (SELECT price FROM listings WHERE id = NEW.listing_id)
    THEN RAISE(ABORT, 'PRICE_CHANGED') END;
  SELECT CASE WHEN COALESCE((SELECT owner_id FROM listings WHERE id = NEW.listing_id), '') = NEW.buyer_id
    THEN RAISE(ABORT, 'CANNOT_BUY_OWN') END;
  SELECT CASE WHEN (SELECT balance FROM users WHERE roblox_id = NEW.buyer_id) < NEW.amount
    THEN RAISE(ABORT, 'INSUFFICIENT_BALANCE') END;
END;

CREATE TRIGGER IF NOT EXISTS process_transaction_after_insert
AFTER INSERT ON transactions
BEGIN
  UPDATE users SET balance = balance - NEW.amount, updated_at = datetime('now')
    WHERE roblox_id = NEW.buyer_id;
  UPDATE users SET balance = balance + NEW.amount, updated_at = datetime('now')
    WHERE roblox_id = NEW.seller_id AND NEW.seller_id IS NOT NULL;
  UPDATE listings SET status = 'sold', sold_to = NEW.buyer_id, sold_at = datetime('now')
    WHERE id = NEW.listing_id;
  INSERT INTO notifications (roblox_id, kind, title, body)
    SELECT owner_id, 'sale', 'تم بيع عقارك',
      'تم شراء «' || title || '» بواسطة لاعب آخر. تمت إضافة قيمة البيع إلى رصيدك.'
    FROM listings WHERE id = NEW.listing_id AND owner_id IS NOT NULL;
  INSERT INTO notifications (roblox_id, kind, title, body)
    SELECT NEW.buyer_id, 'purchase', 'تم شراء البيت بنجاح',
      'أصبحت «' || title || '» ضمن عقاراتك. تم خصم قيمة الشراء من رصيدك.'
    FROM listings WHERE id = NEW.listing_id;
END;


CREATE TABLE IF NOT EXISTS direct_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id TEXT NOT NULL,
  receiver_id TEXT NOT NULL,
  body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 500),
  is_read INTEGER NOT NULL DEFAULT 0,
  message_type TEXT NOT NULL DEFAULT 'text',
  audio_id INTEGER,
  reply_to INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(sender_id) REFERENCES users(roblox_id) ON DELETE CASCADE,
  FOREIGN KEY(receiver_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_direct_messages_pair
  ON direct_messages(sender_id, receiver_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_direct_messages_inbox
  ON direct_messages(receiver_id, is_read, id DESC);


CREATE TABLE IF NOT EXISTS chat_audio (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id TEXT NOT NULL,
  receiver_id TEXT NOT NULL,
  content_type TEXT NOT NULL,
  audio_data BLOB NOT NULL,
  duration_seconds INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(sender_id) REFERENCES users(roblox_id) ON DELETE CASCADE,
  FOREIGN KEY(receiver_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chat_audio_sender ON chat_audio(sender_id, created_at DESC);

CREATE TABLE IF NOT EXISTS chat_calls (
  call_id TEXT PRIMARY KEY,
  caller_id TEXT NOT NULL,
  callee_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('ringing','active','rejected','ended','expired')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY(caller_id) REFERENCES users(roblox_id) ON DELETE CASCADE,
  FOREIGN KEY(callee_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chat_calls_participants ON chat_calls(caller_id, callee_id, status, expires_at);

CREATE TABLE IF NOT EXISTS chat_call_signals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id TEXT NOT NULL,
  sender_id TEXT NOT NULL,
  receiver_id TEXT NOT NULL,
  signal_type TEXT NOT NULL CHECK(signal_type IN ('offer','answer','ice')),
  payload TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  FOREIGN KEY(call_id) REFERENCES chat_calls(call_id) ON DELETE CASCADE,
  FOREIGN KEY(sender_id) REFERENCES users(roblox_id) ON DELETE CASCADE,
  FOREIGN KEY(receiver_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chat_call_signals_poll ON chat_call_signals(call_id, receiver_id, id);

CREATE TABLE IF NOT EXISTS push_subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  roblox_id TEXT NOT NULL,
  endpoint TEXT NOT NULL UNIQUE,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user ON push_subscriptions(roblox_id);


CREATE TABLE IF NOT EXISTS listing_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  listing_id INTEGER NOT NULL,
  buyer_id TEXT NOT NULL,
  rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
  comment TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(listing_id,buyer_id),
  FOREIGN KEY(listing_id) REFERENCES listings(id) ON DELETE CASCADE,
  FOREIGN KEY(buyer_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_listing_reviews_listing ON listing_reviews(listing_id,updated_at DESC);


-- Community groups and persistent community chat servers
CREATE TABLE IF NOT EXISTS community_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  privacy TEXT NOT NULL DEFAULT 'public' CHECK(privacy IN ('public','private')),
  invite_code TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(owner_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS community_group_members (
  group_id INTEGER NOT NULL,
  roblox_id TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('owner','admin','member')),
  joined_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY(group_id,roblox_id),
  FOREIGN KEY(group_id) REFERENCES community_groups(id) ON DELETE CASCADE,
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS community_group_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id INTEGER NOT NULL,
  sender_id TEXT NOT NULL,
  body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 500),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(group_id) REFERENCES community_groups(id) ON DELETE CASCADE,
  FOREIGN KEY(sender_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_community_group_messages ON community_group_messages(group_id,id DESC);

CREATE TABLE IF NOT EXISTS community_servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  is_private INTEGER NOT NULL DEFAULT 0 CHECK(is_private IN (0,1)),
  invite_code TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(owner_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS community_server_members (
  server_id INTEGER NOT NULL,
  roblox_id TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('owner','admin','member')),
  joined_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY(server_id,roblox_id),
  FOREIGN KEY(server_id) REFERENCES community_servers(id) ON DELETE CASCADE,
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS community_server_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  sender_id TEXT NOT NULL,
  body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 500),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(server_id) REFERENCES community_servers(id) ON DELETE CASCADE,
  FOREIGN KEY(sender_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_community_server_messages ON community_server_messages(server_id,id DESC);

CREATE TABLE IF NOT EXISTS ai_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  roblox_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY(roblox_id) REFERENCES users(roblox_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_ai_usage_user_time ON ai_usage(roblox_id,created_at DESC);

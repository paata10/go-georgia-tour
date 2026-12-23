// =========================================================================
// Go Georgia Tour — Full-Stack Server (Node.js + Express + PostgreSQL)
// Ready for Render Web Service + Render PostgreSQL
// =========================================================================

const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "2mb" }));

// Basic security headers
app.use((_req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  next();
});

// ==================== POSTGRESQL CONNECTION ====================
if (!process.env.DATABASE_URL) {
  console.warn("⚠️  DATABASE_URL is not set. Set DATABASE_URL in Render Environment Variables.");
}

const dbUrl = process.env.DATABASE_URL || "";
const needsSsl =
  Boolean(dbUrl) &&
  !dbUrl.includes("localhost") &&
  !dbUrl.includes("127.0.0.1") &&
  (dbUrl.includes(".render.com") || dbUrl.includes("sslmode=require") || process.env.PGSSLMODE === "require");

function createPool(useSsl) {
  const newPool = new Pool({
    connectionString: dbUrl || undefined,
    ssl: useSsl ? { rejectUnauthorized: false } : false
  });
  newPool.on("error", err => {
    console.error("⚠️  Unexpected PostgreSQL pool error:", err.message);
  });
  return newPool;
}

let pool = createPool(needsSsl);

async function ensureDatabaseConnection() {
  if (!dbUrl) {
    throw new Error("DATABASE_URL environment variable is missing. Link a PostgreSQL database in Render.");
  }
  try {
    await pool.query("SELECT 1");
  } catch (err) {
    const msg = String(err && err.message ? err.message : "");
    if (msg.includes("does not support SSL")) {
      await pool.end().catch(() => {});
      pool = createPool(false);
      await pool.query("SELECT 1");
    } else if (msg.includes("SSL") || msg.includes("no pg_hba.conf entry")) {
      await pool.end().catch(() => {});
      pool = createPool(true);
      await pool.query("SELECT 1");
    } else {
      throw err;
    }
  }
}

// ==================== SECURITY HELPERS (BUILT-IN CRYPTO) ====================
const TOKEN_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const TOKEN_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":")) return false;
  const [salt, keyHex] = stored.split(":");
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(keyHex, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function createAdminToken() {
  const exp = Date.now() + TOKEN_TTL_MS;
  const payload = Buffer.from(JSON.stringify({ role: "admin", exp })).toString("base64url");
  const sig = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyAdminToken(token) {
  if (!token || !token.includes(".")) return false;
  const [payload, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", TOKEN_SECRET).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return false;
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return parsed.role === "admin" && Number(parsed.exp) > Date.now();
  } catch (err) {
    return false;
  }
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!verifyAdminToken(token)) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  return next();
}

// ==================== DEFAULT SEED DATA (REAL GEORGIA PHOTOS — WIKIMEDIA COMMONS) ====================
const DEFAULT_SETTINGS = {
  email: "paataghudushauri@gmail.com",
  scriptUrl: "https://script.google.com/macros/s/AKfycbwwAswzbUxpFZJMNMlLFzp25SzXVNlewFdCZedzIbZh02-6BQm2e4VdWKfWH2caaizF/exec",
  heroImage: "./Gemini_Generated_Image_0979d883667177b2.png"
};

const DEFAULT_TOURS = [
  {
    id: "kazbegi",
    titleKa: "ყაზბეგი და გერგეტის სამება",
    titleEn: "Kazbegi & Gergeti Trinity",
    descKa: "ანანურის ციხე, გუდაურის პანორამა და გერგეტის სამება.",
    descEn: "Ananuri Fortress, Gudauri viewpoint & Gergeti Trinity Church.",
    includesKa: "ტრანსპორტი, საწვავი, გიდი/მძღოლი, წყალი.",
    includesEn: "Transport, fuel, guide/driver, water.",
    durationKa: "1 დღე (9–10 სთ)",
    durationEn: "1 day (9–10 hrs)",
    privatePrice: 350,
    groupPrice: 95,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Kazbek,_Gergeti_Trinity_Church_2017.jpg?width=900"
  },
  {
    id: "juta",
    titleKa: "ჯუთა და ჭაუხები",
    titleEn: "Juta & Chaukhi",
    descKa: "ალპური ხეობა და მარტივი ლაშქრობა ჭაუხების ხედით.",
    descEn: "Alpine valley & scenic hike beneath the Chaukhi massif.",
    includesKa: "4x4 ტრანსპორტი, საწვავი, გიდი, წყალი.",
    includesEn: "4x4 transport, fuel, guide, water.",
    durationKa: "1 დღე (10–11 სთ)",
    durationEn: "1 day (10–11 hrs)",
    privatePrice: 450,
    groupPrice: 120,
    image: "./chaukhi-snow.png"
  },
  {
    id: "truso",
    titleKa: "თრუსოს ხეობა",
    titleEn: "Truso Valley",
    descKa: "ტრავერტინები, მინერალური ტბა და ძველი კოშკები.",
    descEn: "Mineral travertines, Abano Lake & medieval towers.",
    includesKa: "4x4 ტრანსპორტი, საწვავი, გიდი, წყალი.",
    includesEn: "4x4 transport, fuel, guide, water.",
    durationKa: "1 დღე (10 სთ)",
    durationEn: "1 day (10 hrs)",
    privatePrice: 420,
    groupPrice: 115,
    image: "./truso-snow.png"
  },
  {
    id: "kakheti",
    titleKa: "კახეთი — სიღნაღი და ღვინის დეგუსტაცია",
    titleEn: "Kakheti & Sighnaghi",
    descKa: "ბოდბის მონასტერი, სიღნაღი და საოჯახო მარანი.",
    descEn: "Bodbe Monastery, Sighnaghi & local winery stop.",
    includesKa: "ტრანსპორტი, საწვავი, გიდი/მძღოლი, წყალი.",
    includesEn: "Transport, fuel, guide/driver, water.",
    durationKa: "1 დღე (9 სთ)",
    durationEn: "1 day (9 hrs)",
    privatePrice: 380,
    groupPrice: 110,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Sighnaghi,_Georgia.jpg?width=900"
  },
  {
    id: "martvili",
    titleKa: "მარტვილის კანიონი და პრომეთეს მღვიმე",
    titleEn: "Martvili Canyon & Prometheus Cave",
    descKa: "მარტვილის კანიონი და პრომეთეს კარსტული მღვიმე.",
    descEn: "Martvili Canyon viewpoints & Prometheus Cave.",
    includesKa: "ტრანსპორტი, საწვავი, მძღოლი/გიდი (ბილეთები ცალკე).",
    includesEn: "Transport, fuel, guide/driver (tickets separate).",
    durationKa: "1 დღე (11–12 სთ)",
    durationEn: "1 day (11–12 hrs)",
    privatePrice: 550,
    groupPrice: 135,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Martvili_canyon_Gruzia_2019_1.jpg?width=900"
  },
  {
    id: "svaneti",
    titleKa: "სვანეთი — მესტია და უშგული",
    titleEn: "Svaneti: Mestia & Ushguli",
    descKa: "მესტია, უშგული, სვანური კოშკები და მყინვარების ხედები.",
    descEn: "Mestia, Ushguli, Svan towers & glacier views.",
    includesKa: "ტრანსპორტი, საწვავი, გიდი/მძღოლი (სასტუმრო ცალკე).",
    includesEn: "Transport, fuel, guide/driver (lodging separate).",
    durationKa: "3 დღე / 2 ღამე",
    durationEn: "3 days / 2 nights",
    privatePrice: 1650,
    groupPrice: 420,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Ushguli_Svaneti_Georgia.JPG?width=900"
  }
];

const DEFAULT_HORSES = [
  {
    id: "h-gergeti",
    titleKa: "გერგეტის ფერდობები",
    titleEn: "Gergeti Slopes",
    durationKa: "1.5 სთ",
    durationEn: "1.5 hrs",
    descKa: "მშვიდი გასეირნება გერგეტის სამებისკენ პანორამული ხედებით.",
    descEn: "Calm scenic ride toward Gergeti Trinity Church.",
    privatePrice: 130,
    groupPrice: 90,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Field_with_Wildflowers_and_Horse_-_Road_to_Gergeti_Trinity_Church_-_Outside_Kazbegi_-_Georgia_(18578101811).jpg?width=900"
  },
  {
    id: "h-elia",
    titleKa: "ელიას მთა (სტეფანწმინდა)",
    titleEn: "Mount Elia (Stepantsminda)",
    durationKa: "2–2.5 სთ",
    durationEn: "2–2.5 hrs",
    descKa: "პანორამული ასვლა ელიას მთის გადასახედზე — მყინვარწვერისა და გერგეტის ხედებით.",
    descEn: "Scenic ridge ride above Stepantsminda with views of Mt. Kazbek & Gergeti.",
    privatePrice: 160,
    groupPrice: 115,
    image: "./elia-snow.png"
  },
  {
    id: "h-sioni",
    titleKa: "სოფელი სიონი (ყაზბეგი)",
    titleEn: "Sioni Village (Kazbegi)",
    durationKa: "2–3 სთ",
    durationEn: "2–3 hrs",
    descKa: "მშვიდი მარშრუტი სოფელ სიონის ხეობასა და ალპურ მდელოებზე (დამწყებთათვისაც).",
    descEn: "Peaceful valley & meadow ride near Sioni village, suitable for beginners.",
    privatePrice: 150,
    groupPrice: 110,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Sioni_Church,_Khevi,_Georgia.jpg?width=900"
  },
  {
    id: "h-juta",
    titleKa: "ჯუთა — მეხუთე სეზონი / ტბა",
    titleEn: "Juta — Fifth Season / Lake",
    durationKa: "2 სთ",
    durationEn: "2 hrs",
    descKa: "ალპური მარშრუტი ჭაუხების მასივის ძირში და ტბამდე.",
    descEn: "Alpine trail beneath Chaukhi massif to the lake.",
    privatePrice: 170,
    groupPrice: 120,
    image: "./chaukhi-snow.png"
  },
  {
    id: "h-truso",
    titleKa: "თრუსოს ხეობის მარშრუტი",
    titleEn: "Truso Valley Ride",
    durationKa: "3 სთ",
    durationEn: "3 hrs",
    descKa: "ხანგრძლივი გასეირნება გაშლილ ხეობაში მინერალურ წყლებთან.",
    descEn: "Extended ride through the wide canyon and mineral springs.",
    privatePrice: 220,
    groupPrice: 160,
    image: "./truso-snow.png"
  }
];

const DEFAULT_STAYS = [
  {
    id: "stay-kazbegi-cottage",
    type: "cottage",
    locationKa: "ყაზბეგი / სტეფანწმინდა",
    locationEn: "Kazbegi / Stepantsminda",
    titleKa: "პანორამული ხის კოტეჯი ყაზბეგში",
    titleEn: "Panoramic Wooden Cottage in Kazbegi",
    descKa: "მყუდრო ხის კოტეჯი მყინვარწვერის ხედით, ბუხრითა და ეზოთი.",
    descEn: "Cozy wooden cottage facing Mt. Kazbek with fireplace and private yard.",
    amenitiesKa: ["Wi-Fi", "მთის ხედი", "ბუხარი", "უფასო პარკინგი"],
    amenitiesEn: ["Wi-Fi", "Mountain View", "Fireplace", "Free Parking"],
    maxGuests: 4,
    pricePerNight: 280,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Kazbegi,_Stepantsminda,_Georgia.jpg?width=900"
  },
  {
    id: "stay-sioni-cottage",
    type: "cottage",
    locationKa: "სოფელი სიონი, ყაზბეგი",
    locationEn: "Sioni Village, Kazbegi",
    titleKa: "საოჯახო კოტეჯი სოფელ სიონში",
    titleEn: "Cozy Family Cottage in Sioni",
    descKa: "მშვიდი გარემო ბუნებაში, ტერასით და სრულად აღჭურვილი სამზარეულოთი.",
    descEn: "Quiet nature retreat with terrace and fully equipped kitchen.",
    amenitiesKa: ["Wi-Fi", "ტერასა", "სამზარეულო", "პარკინგი"],
    amenitiesEn: ["Wi-Fi", "Terrace", "Kitchen", "Free Parking"],
    maxGuests: 6,
    pricePerNight: 240,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Sioni,_Georgia.jpg?width=900"
  },
  {
    id: "stay-stepantsminda-hotel",
    type: "hotel",
    locationKa: "სტეფანწმინდა",
    locationEn: "Stepantsminda",
    titleKa: "ბუტიკ-სასტუმრო სტეფანწმინდაში",
    titleEn: "Boutique Mountain Hotel in Stepantsminda",
    descKa: "კომფორტული ნომრები აივნით და დილის საუზმით.",
    descEn: "Comfortable rooms with balconies and daily breakfast included.",
    amenitiesKa: ["საუზმე", "Wi-Fi", "მთის ხედი", "პარკინგი"],
    amenitiesEn: ["Breakfast", "Wi-Fi", "Mountain View", "Free Parking"],
    maxGuests: 3,
    pricePerNight: 320,
    image: "https://commons.wikimedia.org/wiki/Special:FilePath/Rooms_Hotel_Kazbegi.jpg?width=900"
  },
  {
    id: "stay-juta-lodge",
    type: "hotel",
    locationKa: "ჯუთა",
    locationEn: "Juta",
    titleKa: "ალპური ლოჯი ჯუთაში",
    titleEn: "Alpine Lodge in Juta",
    descKa: "სასტუმრო ჭაუხების ძირში — იდეალურია მოლაშქრეებისა და ოჯახებისთვის.",
    descEn: "Mountain lodge at the foot of Chaukhi — ideal for hikers and families.",
    amenitiesKa: ["საუზმე", "მთის ხედი", "Wi-Fi"],
    amenitiesEn: ["Breakfast", "Mountain View", "Wi-Fi"],
    maxGuests: 4,
    pricePerNight: 290,
    image: "./chaukhi-snow.png"
  }
];

// ==================== DATABASE INITIALIZATION & SEEDING ====================
async function initDatabase() {
  await ensureDatabaseConnection();

  await pool.query(`
    CREATE TABLE IF NOT EXISTS tours (
      id TEXT PRIMARY KEY,
      title_ka TEXT NOT NULL,
      title_en TEXT NOT NULL,
      desc_ka TEXT DEFAULT '',
      desc_en TEXT DEFAULT '',
      includes_ka TEXT DEFAULT '',
      includes_en TEXT DEFAULT '',
      duration_ka TEXT DEFAULT '',
      duration_en TEXT DEFAULT '',
      private_price INTEGER NOT NULL DEFAULT 0,
      group_price INTEGER NOT NULL DEFAULT 0,
      image TEXT DEFAULT '',
      sort_order INTEGER DEFAULT 0
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS horses (
      id TEXT PRIMARY KEY,
      title_ka TEXT NOT NULL,
      title_en TEXT NOT NULL,
      duration_ka TEXT DEFAULT '',
      duration_en TEXT DEFAULT '',
      desc_ka TEXT DEFAULT '',
      desc_en TEXT DEFAULT '',
      private_price INTEGER NOT NULL DEFAULT 0,
      group_price INTEGER NOT NULL DEFAULT 0,
      image TEXT DEFAULT '',
      sort_order INTEGER DEFAULT 0
    );
  `);

  // Safe migration for existing databases created before horse photos were added
  await pool.query(`ALTER TABLE horses ADD COLUMN IF NOT EXISTS image TEXT DEFAULT '';`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS stays (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL DEFAULT 'cottage',
      location_ka TEXT DEFAULT '',
      location_en TEXT DEFAULT '',
      title_ka TEXT NOT NULL,
      title_en TEXT NOT NULL,
      desc_ka TEXT DEFAULT '',
      desc_en TEXT DEFAULT '',
      amenities_ka JSONB DEFAULT '[]'::jsonb,
      amenities_en JSONB DEFAULT '[]'::jsonb,
      max_guests INTEGER NOT NULL DEFAULT 2,
      price_per_night INTEGER NOT NULL DEFAULT 0,
      image TEXT DEFAULT '',
      sort_order INTEGER DEFAULT 0
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS bookings (
      id TEXT PRIMARY KEY,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      category TEXT NOT NULL,
      service TEXT NOT NULL,
      offer_type TEXT DEFAULT '',
      date TEXT DEFAULT '',
      tour_time TEXT DEFAULT '',
      check_in TEXT DEFAULT '',
      check_out TEXT DEFAULT '',
      nights INTEGER DEFAULT 0,
      guests INTEGER DEFAULT 1,
      price TEXT DEFAULT '',
      formula TEXT DEFAULT '',
      name TEXT NOT NULL,
      phone TEXT NOT NULL,
      email TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'new'
    );
  `);

  await pool.query(`ALTER TABLE bookings ADD COLUMN IF NOT EXISTS tour_time TEXT DEFAULT '';`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS tour_locks (
      id TEXT PRIMARY KEY,
      target_type TEXT NOT NULL DEFAULT 'tour',
      target_id TEXT NOT NULL,
      start_date TEXT NOT NULL,
      end_date TEXT NOT NULL,
      all_day BOOLEAN NOT NULL DEFAULT TRUE,
      start_time TEXT DEFAULT '',
      end_time TEXT DEFAULT '',
      reason TEXT DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);

  // Seed Tours if empty, or upgrade old generic Unsplash URLs on default items
  const tourCount = Number((await pool.query("SELECT COUNT(*) FROM tours")).rows[0].count);
  if (tourCount === 0) {
    for (let i = 0; i < DEFAULT_TOURS.length; i++) {
      const t = DEFAULT_TOURS[i];
      await pool.query(
        `INSERT INTO tours (id, title_ka, title_en, desc_ka, desc_en, includes_ka, includes_en, duration_ka, duration_en, private_price, group_price, image, sort_order)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT (id) DO NOTHING`,
        [t.id, t.titleKa, t.titleEn, t.descKa, t.descEn, t.includesKa, t.includesEn, t.durationKa, t.durationEn, t.privatePrice, t.groupPrice, t.image, i]
      );
    }
  } else {
    for (const t of DEFAULT_TOURS) {
      await pool.query(
        `UPDATE tours SET image = $1 WHERE id = $2 AND (image IS NULL OR image = '' OR image LIKE 'https://images.unsplash.com/%' OR image LIKE '%A_view_from_the_trail_from_Juta_to_Chaukhi_Pass%' OR image LIKE '%Chaukhi_Mountain,_Mtskheta-Mtianeti,_Georgia%' OR image LIKE '%Truso_valley_fossil_travertines%')`,
        [t.image, t.id]
      );
    }
  }

  // Seed Horses if empty, or fill authentic Georgia & snowy Kazbegi images
  const horseCount = Number((await pool.query("SELECT COUNT(*) FROM horses")).rows[0].count);
  if (horseCount === 0) {
    for (let i = 0; i < DEFAULT_HORSES.length; i++) {
      const h = DEFAULT_HORSES[i];
      await pool.query(
        `INSERT INTO horses (id, title_ka, title_en, duration_ka, duration_en, desc_ka, desc_en, private_price, group_price, image, sort_order)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (id) DO NOTHING`,
        [h.id, h.titleKa, h.titleEn, h.durationKa, h.durationEn, h.descKa, h.descEn, h.privatePrice, h.groupPrice, h.image, i]
      );
    }
  } else {
    for (const h of DEFAULT_HORSES) {
      await pool.query(
        `UPDATE horses SET image = $1 WHERE id = $2 AND (image IS NULL OR image = '' OR image LIKE 'https://images.unsplash.com/%' OR image LIKE '%Horses_on_forest_lawn%' OR image LIKE '%Stepantsminda-Kazbegi%' OR image LIKE '%Tina_Lake%' OR image LIKE '%Truso_Valley_2022%')`,
        [h.image, h.id]
      );
    }
  }

  // Seed Stays if empty, or upgrade old URLs on default items
  const stayCount = Number((await pool.query("SELECT COUNT(*) FROM stays")).rows[0].count);
  if (stayCount === 0) {
    for (let i = 0; i < DEFAULT_STAYS.length; i++) {
      const s = DEFAULT_STAYS[i];
      await pool.query(
        `INSERT INTO stays (id, type, location_ka, location_en, title_ka, title_en, desc_ka, desc_en, amenities_ka, amenities_en, max_guests, price_per_night, image, sort_order)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12,$13,$14) ON CONFLICT (id) DO NOTHING`,
        [s.id, s.type, s.locationKa, s.locationEn, s.titleKa, s.titleEn, s.descKa, s.descEn, JSON.stringify(s.amenitiesKa), JSON.stringify(s.amenitiesEn), s.maxGuests, s.pricePerNight, s.image, i]
      );
    }
  } else {
    for (const s of DEFAULT_STAYS) {
      await pool.query(
        `UPDATE stays SET image = $1 WHERE id = $2 AND (image IS NULL OR image = '' OR image LIKE 'https://images.unsplash.com/%' OR image LIKE '%Village_Juta,_Georgia_(7340553266)%' OR image LIKE '%Scenery_at_Juta%')`,
        [s.image, s.id]
      );
    }
  }

  // Seed default settings & initial admin password hash
  for (const [key, value] of Object.entries(DEFAULT_SETTINGS)) {
    await pool.query(
      "INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
      [key, value]
    );
  }
  const initialAdminPass = process.env.ADMIN_PASSWORD || "admin123";
  await pool.query(
    "INSERT INTO settings (key, value) VALUES ('adminPasswordHash', $1) ON CONFLICT (key) DO NOTHING",
    [hashPassword(initialAdminPass)]
  );
}

// ==================== STATIC LOCAL IMAGES ROUTES ====================
const LOCAL_IMAGE_ALIASES = {
  "Gemini_Generated_Image_0979d883667177b2.png": ["Gemini_Generated_Image_0979d883667177b2.png"],
  "truso-snow.png": ["truso-snow.png", "watermarked_img_12589391084955694959.png"],
  "watermarked_img_12589391084955694959.png": ["watermarked_img_12589391084955694959.png", "truso-snow.png"],
  "elia-snow.png": ["elia-snow.png", "watermarked_img_17248779260673672155.png"],
  "watermarked_img_17248779260673672155.png": ["watermarked_img_17248779260673672155.png", "elia-snow.png"],
  "chaukhi-snow.png": ["chaukhi-snow.png", "watermarked_img_10455014531225501651.png"],
  "watermarked_img_10455014531225501651.png": ["watermarked_img_10455014531225501651.png", "chaukhi-snow.png"]
};

function findLocalImageFile(requestedName) {
  const names = LOCAL_IMAGE_ALIASES[requestedName];
  if (!names) return null;
  const dirs = [
    __dirname,
    path.join(__dirname, "images"),
    path.join(__dirname, "public"),
    path.join(__dirname, "public", "images")
  ];
  for (const name of names) {
    for (const dir of dirs) {
      const fullPath = path.join(dir, name);
      if (fs.existsSync(fullPath)) return fullPath;
    }
  }
  return null;
}

app.get(
  Object.keys(LOCAL_IMAGE_ALIASES).flatMap(name => [`/${name}`, `/images/${name}`]),
  (req, res) => {
    const fileName = path.basename(req.path);
    const found = findLocalImageFile(fileName);
    if (found) {
      res.setHeader("Cache-Control", "public, max-age=86400");
      return res.sendFile(found);
    }
    return res.status(404).end();
  }
);

// ==================== ROW MAPPERS & LOCK HELPERS ====================
function mapTour(r) {
  return {
    id: r.id,
    titleKa: r.title_ka,
    titleEn: r.title_en,
    descKa: r.desc_ka,
    descEn: r.desc_en,
    includesKa: r.includes_ka,
    includesEn: r.includes_en,
    durationKa: r.duration_ka,
    durationEn: r.duration_en,
    privatePrice: Number(r.private_price),
    groupPrice: Number(r.group_price),
    image: r.image
  };
}

function mapHorse(r) {
  return {
    id: r.id,
    titleKa: r.title_ka,
    titleEn: r.title_en,
    durationKa: r.duration_ka,
    durationEn: r.duration_en,
    descKa: r.desc_ka,
    descEn: r.desc_en,
    privatePrice: Number(r.private_price),
    groupPrice: Number(r.group_price),
    image: r.image || ""
  };
}

function mapStay(r) {
  return {
    id: r.id,
    type: r.type,
    locationKa: r.location_ka,
    locationEn: r.location_en,
    titleKa: r.title_ka,
    titleEn: r.title_en,
    descKa: r.desc_ka,
    descEn: r.desc_en,
    amenitiesKa: Array.isArray(r.amenities_ka) ? r.amenities_ka : [],
    amenitiesEn: Array.isArray(r.amenities_en) ? r.amenities_en : [],
    maxGuests: Number(r.max_guests),
    pricePerNight: Number(r.price_per_night),
    image: r.image
  };
}

function mapBooking(r) {
  return {
    id: r.id,
    createdAt: r.created_at,
    category: r.category,
    service: r.service,
    offerType: r.offer_type,
    date: r.date,
    time: r.tour_time || "",
    checkIn: r.check_in,
    checkOut: r.check_out,
    nights: Number(r.nights || 0),
    guests: Number(r.guests || 1),
    price: r.price,
    formula: r.formula,
    name: r.name,
    phone: r.phone,
    email: r.email,
    notes: r.notes,
    status: r.status
  };
}

function mapLock(r) {
  return {
    id: r.id,
    targetType: r.target_type,
    targetId: r.target_id,
    startDate: r.start_date,
    endDate: r.end_date,
    allDay: Boolean(r.all_day),
    startTime: r.start_time || "",
    endTime: r.end_time || "",
    reason: r.reason || "",
    createdAt: r.created_at
  };
}

function lockMatchesService(lock, category, itemId) {
  if (lock.targetId === "all") return category === "tour" || category === "horse";
  if (lock.targetId === "all_tours") return category === "tour";
  if (lock.targetId === "all_horses") return category === "horse";
  return lock.targetType === category && lock.targetId === itemId;
}

function findConflictingLock(locks, category, itemId, dateStr, timeStr) {
  if (!dateStr || (category !== "tour" && category !== "horse")) return null;
  for (const lock of locks) {
    if (!lockMatchesService(lock, category, itemId)) continue;
    if (dateStr < lock.startDate || dateStr > lock.endDate) continue;
    if (lock.allDay || !lock.startTime || !lock.endTime) {
      return lock;
    }
    const chosenTime = timeStr || "09:00";
    if (chosenTime >= lock.startTime && chosenTime <= lock.endTime) {
      return lock;
    }
  }
  return null;
}

async function getPublicSettings() {
  const res = await pool.query("SELECT key, value FROM settings WHERE key IN ('email', 'scriptUrl', 'heroImage')");
  const out = Object.assign({}, DEFAULT_SETTINGS);
  for (const row of res.rows) {
    if (row.value) out[row.key] = row.value;
  }
  return out;
}

// ==================== PUBLIC API ROUTES ====================
app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: "connected" });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/api/data", async (_req, res) => {
  try {
    const [toursRes, horsesRes, staysRes, locksRes, settings] = await Promise.all([
      pool.query("SELECT * FROM tours ORDER BY sort_order ASC, id ASC"),
      pool.query("SELECT * FROM horses ORDER BY sort_order ASC, id ASC"),
      pool.query("SELECT * FROM stays ORDER BY sort_order ASC, id ASC"),
      pool.query("SELECT * FROM tour_locks ORDER BY start_date ASC, created_at DESC"),
      getPublicSettings()
    ]);
    res.json({
      tours: toursRes.rows.map(mapTour),
      horses: horsesRes.rows.map(mapHorse),
      stays: staysRes.rows.map(mapStay),
      locks: locksRes.rows.map(mapLock),
      settings
    });
  } catch (err) {
    console.error("GET /api/data error:", err);
    res.status(500).json({ error: "Failed to load catalog data" });
  }
});

app.post("/api/bookings", async (req, res) => {
  try {
    const b = req.body || {};
    const category = String(b.category || "tour");
    if (!b.service || !b.name || (!b.phone && category !== "inquiry")) {
      return res.status(400).json({ error: "Missing required booking fields" });
    }

    const itemId = String(b.itemId || "");
    const dateStr = String(b.date || "");
    const timeStr = String(b.time || "");

    // Enforce tour/horseback date & time locks on server side
    if ((category === "tour" || category === "horse") && dateStr) {
      const locksRes = await pool.query("SELECT * FROM tour_locks");
      const conflict = findConflictingLock(locksRes.rows.map(mapLock), category, itemId, dateStr, timeStr);
      if (conflict) {
        return res.status(409).json({
          error: "Selected date/time is locked",
          code: "TOUR_LOCKED",
          lock: conflict
        });
      }
    }

    const id = String(b.id || `GGT-${Date.now().toString().slice(-6)}`);
    const insertRes = await pool.query(
      `INSERT INTO bookings (id, category, service, offer_type, date, tour_time, check_in, check_out, nights, guests, price, formula, name, phone, email, notes, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
       RETURNING *`,
      [
        id,
        category,
        String(b.service).trim(),
        String(b.offerType || ""),
        dateStr,
        timeStr,
        String(b.checkIn || ""),
        String(b.checkOut || ""),
        Math.max(0, Number(b.nights) || 0),
        Math.max(1, Number(b.guests) || 1),
        String(b.price || ""),
        String(b.formula || ""),
        String(b.name).trim(),
        String(b.phone || "—").trim(),
        String(b.email || "").trim(),
        String(b.notes || "").trim(),
        "new"
      ]
    );
    const saved = mapBooking(insertRes.rows[0]);

    // Forward booking to Google Apps Script (non-blocking for client response)
    const settings = await getPublicSettings();
    if (settings.scriptUrl && typeof fetch === "function") {
      fetch(settings.scriptUrl, {
        method: "POST",
        redirect: "follow",
        headers: { "Content-Type": "text/plain;charset=utf-8" },
        body: JSON.stringify(saved)
      }).catch(err => console.warn("Apps Script forward warning:", err.message));
    }

    return res.status(201).json({ ok: true, booking: saved });
  } catch (err) {
    console.error("POST /api/bookings error:", err);
    return res.status(500).json({ error: "Failed to save booking" });
  }
});

// ==================== ADMIN API ROUTES ====================
app.post("/api/admin/login", async (req, res) => {
  try {
    const password = String((req.body && req.body.password) || "");
    const row = (await pool.query("SELECT value FROM settings WHERE key = 'adminPasswordHash'")).rows[0];
    if (!row || !verifyPassword(password, row.value)) {
      return res.status(401).json({ error: "Invalid password" });
    }
    return res.json({ ok: true, token: createAdminToken() });
  } catch (err) {
    console.error("POST /api/admin/login error:", err);
    return res.status(500).json({ error: "Login error" });
  }
});

app.get("/api/admin/bookings", requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query("SELECT * FROM bookings ORDER BY created_at DESC");
    return res.json({ bookings: result.rows.map(mapBooking) });
  } catch (err) {
    return res.status(500).json({ error: "Failed to load bookings" });
  }
});

app.patch("/api/admin/bookings/:id", requireAdmin, async (req, res) => {
  try {
    const status = String((req.body && req.body.status) || "");
    if (!["new", "confirmed", "cancelled"].includes(status)) {
      return res.status(400).json({ error: "Invalid status" });
    }
    const result = await pool.query("UPDATE bookings SET status = $1 WHERE id = $2 RETURNING *", [status, req.params.id]);
    if (!result.rows.length) return res.status(404).json({ error: "Booking not found" });
    return res.json({ ok: true, booking: mapBooking(result.rows[0]) });
  } catch (err) {
    return res.status(500).json({ error: "Failed to update booking" });
  }
});

app.delete("/api/admin/bookings/:id", requireAdmin, async (req, res) => {
  try {
    await pool.query("DELETE FROM bookings WHERE id = $1", [req.params.id]);
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ error: "Failed to delete booking" });
  }
});

app.post("/api/admin/tours", requireAdmin, async (req, res) => {
  try {
    const t = req.body || {};
    if (!t.titleKa || !t.titleEn) {
      return res.status(400).json({ error: "Tour title is required" });
    }
    const id = String(t.id || `tour-${Date.now()}`);
    const fallbackImg = "https://commons.wikimedia.org/wiki/Special:FilePath/Gergeti_Trinity_Church_and_Mt._Kazbeg_01.jpg?width=900";
    const result = await pool.query(
      `INSERT INTO tours (id, title_ka, title_en, desc_ka, desc_en, includes_ka, includes_en, duration_ka, duration_en, private_price, group_price, image, sort_order)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,99) RETURNING *`,
      [
        id,
        String(t.titleKa).trim(),
        String(t.titleEn).trim(),
        String(t.descKa || "საავტორო მარშრუტი Go Georgia Tour-ისგან."),
        String(t.descEn || "Signature itinerary by Go Georgia Tour."),
        String(t.includesKa || "ტრანსპორტი, საწვავი, გიდი/მძღოლი, წყალი."),
        String(t.includesEn || "Transport, fuel, guide/driver, water."),
        String(t.durationKa || "1 დღე"),
        String(t.durationEn || "1 day"),
        Math.max(0, Number(t.privatePrice) || 0),
        Math.max(0, Number(t.groupPrice) || 0),
        String(t.image || fallbackImg)
      ]
    );
    return res.status(201).json({ ok: true, tour: mapTour(result.rows[0]) });
  } catch (err) {
    return res.status(500).json({ error: "Failed to create tour" });
  }
});

app.put("/api/admin/tours/:id", requireAdmin, async (req, res) => {
  try {
    const priv = Math.max(0, Number(req.body && req.body.privatePrice) || 0);
    const grp = Math.max(0, Number(req.body && req.body.groupPrice) || 0);
    const result = await pool.query(
      "UPDATE tours SET private_price = $1, group_price = $2 WHERE id = $3 RETURNING *",
      [priv, grp, req.params.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: "Tour not found" });
    return res.json({ ok: true, tour: mapTour(result.rows[0]) });
  } catch (err) {
    return res.status(500).json({ error: "Failed to update tour" });
  }
});

app.delete("/api/admin/tours/:id", requireAdmin, async (req, res) => {
  try {
    await pool.query("DELETE FROM tours WHERE id = $1", [req.params.id]);
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ error: "Failed to delete tour" });
  }
});

app.put("/api/admin/horses/:id", requireAdmin, async (req, res) => {
  try {
    const priv = Math.max(0, Number(req.body && req.body.privatePrice) || 0);
    const grp = Math.max(0, Number(req.body && req.body.groupPrice) || 0);
    const result = await pool.query(
      "UPDATE horses SET private_price = $1, group_price = $2 WHERE id = $3 RETURNING *",
      [priv, grp, req.params.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: "Horse route not found" });
    return res.json({ ok: true, horse: mapHorse(result.rows[0]) });
  } catch (err) {
    return res.status(500).json({ error: "Failed to update horse route" });
  }
});

app.post("/api/admin/stays", requireAdmin, async (req, res) => {
  try {
    const s = req.body || {};
    if (!s.titleKa || !s.titleEn) {
      return res.status(400).json({ error: "Stay title is required" });
    }
    const id = String(s.id || `stay-${Date.now()}`);
    const fallbackImg = "https://commons.wikimedia.org/wiki/Special:FilePath/Kazbegi,_Stepantsminda,_Georgia.jpg?width=900";
    const result = await pool.query(
      `INSERT INTO stays (id, type, location_ka, location_en, title_ka, title_en, desc_ka, desc_en, amenities_ka, amenities_en, max_guests, price_per_night, image, sort_order)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12,$13,99) RETURNING *`,
      [
        id,
        s.type === "hotel" ? "hotel" : "cottage",
        String(s.locationKa || "ყაზბეგი"),
        String(s.locationEn || "Kazbegi"),
        String(s.titleKa).trim(),
        String(s.titleEn).trim(),
        String(s.descKa || "კომფორტული განთავსება მთის ხედებით."),
        String(s.descEn || "Comfortable stay with mountain views."),
        JSON.stringify(Array.isArray(s.amenitiesKa) ? s.amenitiesKa : ["Wi-Fi", "მთის ხედი", "პარკინგი"]),
        JSON.stringify(Array.isArray(s.amenitiesEn) ? s.amenitiesEn : ["Wi-Fi", "Mountain View", "Parking"]),
        Math.max(1, Number(s.maxGuests) || 2),
        Math.max(0, Number(s.pricePerNight) || 0),
        String(s.image || fallbackImg)
      ]
    );
    return res.status(201).json({ ok: true, stay: mapStay(result.rows[0]) });
  } catch (err) {
    return res.status(500).json({ error: "Failed to create stay" });
  }
});

app.put("/api/admin/stays/:id", requireAdmin, async (req, res) => {
  try {
    const price = Math.max(0, Number(req.body && req.body.pricePerNight) || 0);
    const guests = Math.max(1, Number(req.body && req.body.maxGuests) || 2);
    const result = await pool.query(
      "UPDATE stays SET price_per_night = $1, max_guests = $2 WHERE id = $3 RETURNING *",
      [price, guests, req.params.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: "Stay not found" });
    return res.json({ ok: true, stay: mapStay(result.rows[0]) });
  } catch (err) {
    return res.status(500).json({ error: "Failed to update stay" });
  }
});

app.delete("/api/admin/stays/:id", requireAdmin, async (req, res) => {
  try {
    await pool.query("DELETE FROM stays WHERE id = $1", [req.params.id]);
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ error: "Failed to delete stay" });
  }
});

// ==================== ADMIN TOUR LOCKS (SCHEDULE BLOCKING) ====================
app.post("/api/admin/locks", requireAdmin, async (req, res) => {
  try {
    const l = req.body || {};
    const targetType = ["tour", "horse", "all"].includes(l.targetType) ? l.targetType : "tour";
    const targetId = String(l.targetId || "").trim();
    const startDate = String(l.startDate || "").trim();
    const endDate = String(l.endDate || startDate).trim();
    const allDay = l.allDay !== false;
    const startTime = allDay ? "" : String(l.startTime || "09:00").trim();
    const endTime = allDay ? "" : String(l.endTime || "18:00").trim();
    const reason = String(l.reason || "").trim();

    if (!targetId || !startDate || !endDate || endDate < startDate) {
      return res.status(400).json({ error: "Invalid lock dates or target" });
    }
    if (!allDay && startTime && endTime && endTime < startTime) {
      return res.status(400).json({ error: "End time must be after start time" });
    }

    const id = String(l.id || `lock-${Date.now()}`);
    const result = await pool.query(
      `INSERT INTO tour_locks (id, target_type, target_id, start_date, end_date, all_day, start_time, end_time, reason)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [id, targetType, targetId, startDate, endDate, allDay, startTime, endTime, reason]
    );
    return res.status(201).json({ ok: true, lock: mapLock(result.rows[0]) });
  } catch (err) {
    console.error("POST /api/admin/locks error:", err);
    return res.status(500).json({ error: "Failed to create lock" });
  }
});

app.delete("/api/admin/locks/:id", requireAdmin, async (req, res) => {
  try {
    await pool.query("DELETE FROM tour_locks WHERE id = $1", [req.params.id]);
    return res.json({ ok: true });
  } catch (err) {
    return res.status(500).json({ error: "Failed to delete lock" });
  }
});

app.put("/api/admin/settings", requireAdmin, async (req, res) => {
  try {
    const { email, scriptUrl, heroImage, newPassword } = req.body || {};
    if (email) {
      await pool.query(
        "INSERT INTO settings (key, value) VALUES ('email', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        [String(email).trim()]
      );
    }
    if (typeof scriptUrl === "string") {
      await pool.query(
        "INSERT INTO settings (key, value) VALUES ('scriptUrl', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        [scriptUrl.trim()]
      );
    }
    if (typeof heroImage === "string" && heroImage.trim()) {
      await pool.query(
        "INSERT INTO settings (key, value) VALUES ('heroImage', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        [heroImage.trim()]
      );
    }
    if (newPassword && String(newPassword).trim().length >= 4) {
      await pool.query(
        "INSERT INTO settings (key, value) VALUES ('adminPasswordHash', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
        [hashPassword(String(newPassword).trim())]
      );
    }
    const settings = await getPublicSettings();
    return res.json({ ok: true, settings });
  } catch (err) {
    return res.status(500).json({ error: "Failed to update settings" });
  }
});

// Return JSON 404 for unknown API paths instead of index.html (Express 4 & 5 compatible)
app.use("/api", (_req, res) => {
  res.status(404).json({ error: "API route not found" });
});

// ==================== SERVE FRONTEND (index.html) ====================
app.use((req, res, next) => {
  if (req.method !== "GET") return next();
  const inPublic = path.join(__dirname, "public", "index.html");
  const inRoot = path.join(__dirname, "index.html");
  const target = fs.existsSync(inPublic) ? inPublic : inRoot;
  if (fs.existsSync(target)) {
    return res.sendFile(target);
  }
  return res.status(404).send("index.html not found. Place index.html in project root or /public folder.");
});

// ==================== START SERVER ====================
initDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`✅ Go Georgia Tour Full-Stack server running on port ${PORT}`);
    });
  })
  .catch(err => {
    console.error("❌ Database initialization failed:", err);
    process.exit(1);
  });

import express from 'express'
import path from 'path'
import fs from 'fs'
import cookieParser from 'cookie-parser'
import crypto from 'crypto'
import { fileURLToPath } from 'url'
import nodemailer from 'nodemailer'
import dotenv from 'dotenv'
dotenv.config()
import { Redis } from '@upstash/redis'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

const app = express()
const PORT = process.env.PORT || 3000
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://achilt-git-main-crifs-projects.vercel.app,http://localhost:3000,https://autoachilt.mn,http://autoachilt.mn').split(',').map(s => s.trim()).filter(Boolean)

const DEFAULT_DATA_DIR = process.env.VERCEL ? path.join('/tmp', 'data') : path.join(__dirname, 'data')
const DATA_DIR = process.env.DATA_DIR || DEFAULT_DATA_DIR
const USERS_FILE = path.join(DATA_DIR, 'users.json')
const SUBMISSIONS_FILE = path.join(DATA_DIR, 'submissions.json')

const USE_REDIS = !!(process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN)
const redis = USE_REDIS ? new Redis({ url: process.env.UPSTASH_REDIS_REST_URL, token: process.env.UPSTASH_REDIS_REST_TOKEN }) : null

function ensureDataFiles() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true })
  if (!fs.existsSync(USERS_FILE)) {
    const defaultAdmin = {
      id: 'admin',
      username: 'admin',
      role: 'admin',
      passwordHash: hashPassword('admin123')
    }
    fs.writeFileSync(USERS_FILE, JSON.stringify([defaultAdmin], null, 2))
  } else {
    try {
      const users = readJson(USERS_FILE)
      const admin = users.find(u => u.username === 'admin')
      if (admin && (!admin.passwordHash || typeof admin.passwordHash !== 'string' || !admin.passwordHash.includes(':'))) {
        admin.passwordHash = hashPassword('admin123')
        writeJson(USERS_FILE, users)
      }
    } catch {}
  }
  if (!fs.existsSync(SUBMISSIONS_FILE)) {
    fs.writeFileSync(SUBMISSIONS_FILE, JSON.stringify([], null, 2))
  }
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf-8'))
  } catch {
    return []
  }
}

function writeJson(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2))
}

async function readUsersStore() {
  if (USE_REDIS) {
    const v = await redis.get('users')
    let users = []
    try { users = Array.isArray(v) ? v : (v ? JSON.parse(v) : []) } catch { users = [] }
    const hasAdmin = users.find(u => u.username === 'admin')
    if (!hasAdmin) {
      const defaultAdmin = { id: 'admin', username: 'admin', role: 'admin', passwordHash: hashPassword('admin123') }
      users.unshift(defaultAdmin)
      await redis.set('users', JSON.stringify(users))
    }
    return users
  }
  return readJson(USERS_FILE)
}

async function writeUsersStore(users) {
  if (USE_REDIS) { await redis.set('users', JSON.stringify(users)); return }
  writeJson(USERS_FILE, users)
}

async function readSubmissionsStore() {
  if (USE_REDIS) {
    const v = await redis.get('submissions')
    try { return Array.isArray(v) ? v : (v ? JSON.parse(v) : []) } catch { return [] }
  }
  return readJson(SUBMISSIONS_FILE)
}

async function writeSubmissionsStore(subs) {
  if (USE_REDIS) { await redis.set('submissions', JSON.stringify(subs)); return }
  writeJson(SUBMISSIONS_FILE, subs)
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16)
  const hash = crypto.scryptSync(password, salt, 64)
  return `${salt.toString('hex')}:${hash.toString('hex')}`
}

function verifyPassword(password, stored) {
  const [saltHex, hashHex] = stored.split(':')
  const salt = Buffer.from(saltHex, 'hex')
  const hash = crypto.scryptSync(password, salt, 64)
  return crypto.timingSafeEqual(hash, Buffer.from(hashHex, 'hex'))
}

app.use(express.json())
app.use(cookieParser())
app.use(express.urlencoded({ extended: true }))
app.use(express.static(path.join(__dirname, 'public')))
app.use((req, res, next) => {
  const origin = req.headers.origin
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.header('Access-Control-Allow-Origin', origin)
    res.header('Vary', 'Origin')
    res.header('Access-Control-Allow-Credentials', 'true')
    res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization')
    res.header('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS')
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204)
  next()
})

const sessions = new Map()

function cookieOptionsForRequest(req) {
  const origin = req.headers.origin || ''
  const crossSite = origin && ALLOWED_ORIGINS.includes(origin) && origin.startsWith('https://')
  return { httpOnly: true, sameSite: crossSite ? 'none' : 'lax', secure: crossSite }
}

function createSession(user) {
  const token = crypto.randomBytes(24).toString('hex')
  sessions.set(token, { username: user.username, role: user.role, createdAt: Date.now() })
  return token
}

function requireAuth(req, res, next) {
  const token = req.cookies['session']
  if (!token || !sessions.has(token)) return res.status(401).json({ error: 'Unauthorized' })
  req.user = sessions.get(token)
  next()
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Unauthorized' })
    const allowed = req.user.role === role || req.user.role === 'admin'
    if (!allowed) return res.status(403).json({ error: 'Forbidden' })
    next()
  }
}

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body
  if (!username || !password) return res.status(400).json({ error: 'Нууц үг буруу байна.' })
  const users = await readUsersStore()
  const user = users.find(u => u.username === username)
  if (!user || !verifyPassword(password, user.passwordHash)) return res.status(401).json({ error: 'Нууц үг буруу байна.' })
  const token = createSession(user)
  res.cookie('session', token, cookieOptionsForRequest(req))
  res.json({ ok: true, role: user.role })
})

app.post('/api/logout', requireAuth, (req, res) => {
  const token = req.cookies['session']
  sessions.delete(token)
  res.clearCookie('session', cookieOptionsForRequest(req))
  res.json({ ok: true })
})

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ username: req.user.username, role: req.user.role })
})

app.get('/api/submissions', requireAuth, requireRole('moderator'), async (req, res) => {
  const subs = await readSubmissionsStore()
  res.json(subs)
})

app.post('/api/submit', async (req, res) => {
  const { locationText, lat, lng, phone } = req.body
  if (!phone) return res.status(400).json({ error: 'Та утасны дугаар оруулсанаар таны захиалга үүсгэгдэнэ.' })
  const submissions = await readSubmissionsStore()
  const id = crypto.randomUUID()
  submissions.push({ id, locationText: locationText || '', lat: lat ?? null, lng: lng ?? null, phone, status: 'new', createdAt: Date.now() })
  await writeSubmissionsStore(submissions)
  const sub = submissions[submissions.length - 1]
  sendSubmissionEmail(sub).catch(() => {})
  res.json({ ok: true, id })
})

app.get('/health', (req, res) => {
  const emailReady = !!mailConfig()
  res.json({ ok: true, emailReady })
})

app.post('/api/test-email', requireAuth, requireRole('admin'), async (req, res) => {
  const cfg = mailConfig()
  if (!cfg) return res.status(400).json({ error: 'Email config invalid' })
  const sub = { locationText: 'Тест байршил', lat: null, lng: null, phone: '00000000', createdAt: Date.now() }
  try {
    await sendSubmissionEmail(sub)
    res.json({ ok: true })
  } catch (e) {
    res.status(500).json({ error: 'Failed to send' })
  }
})

app.patch('/api/submissions/:id/status', requireAuth, requireRole('admin'), async (req, res) => {
  const { id } = req.params
  const { status } = req.body
  const allowed = ['new', 'accepted', 'canceled']
  if (!allowed.includes(status)) return res.status(400).json({ error: 'Invalid status' })
  const subs = await readSubmissionsStore()
  const s = subs.find(x => x.id === id)
  if (!s) return res.status(404).json({ error: 'Not found' })
  s.status = status
  await writeSubmissionsStore(subs)
  res.json({ ok: true })
})

app.get('/api/users', requireAuth, requireRole('admin'), async (req, res) => {
  const users = (await readUsersStore()).map(({ passwordHash, ...rest }) => rest)
  res.json(users)
})

app.post('/api/users', requireAuth, requireRole('admin'), async (req, res) => {
  const { username, password, role, email } = req.body
  if (!username || !password || !role) return res.status(400).json({ error: 'Missing fields' })
  if (!['admin', 'moderator'].includes(role)) return res.status(400).json({ error: 'Invalid role' })
  const users = await readUsersStore()
  if (users.find(u => u.username === username)) return res.status(409).json({ error: 'Username exists' })
  const user = { id: crypto.randomUUID(), username, role, email: (email || '').trim(), passwordHash: hashPassword(password) }
  users.push(user)
  await writeUsersStore(users)
  res.json({ ok: true, id: user.id })
})

app.delete('/api/users/:id', requireAuth, requireRole('admin'), async (req, res) => {
  const { id } = req.params
  const users = await readUsersStore()
  const idx = users.findIndex(u => u.id === id)
  if (idx === -1) return res.status(404).json({ error: 'Not found' })
  const removed = users.splice(idx, 1)[0]
  await writeUsersStore(users)
  res.json({ ok: true, id: removed.id })
})

ensureDataFiles()

if (!process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`)
  })
}

export default app

function mailConfig() {
  const host = process.env.SMTP_HOST
  const port = process.env.SMTP_PORT ? parseInt(process.env.SMTP_PORT, 10) : 587
  const secure = (process.env.SMTP_SECURE || 'false').toLowerCase() === 'true'
  const user = process.env.SMTP_USER
  const pass = process.env.SMTP_PASS
  const to = (process.env.EMAIL_TO || '').split(',').map(s => s.trim()).filter(Boolean)
  const cc = (process.env.EMAIL_CC || '').split(',').map(s => s.trim()).filter(Boolean)
  const bcc = (process.env.EMAIL_BCC || '').split(',').map(s => s.trim()).filter(Boolean)
  const from = process.env.EMAIL_FROM || 'no-reply@localhost'
  const enabled = (process.env.EMAIL_ENABLED || 'true').toLowerCase() === 'true'
  const subjectPrefix = process.env.EMAIL_SUBJECT_PREFIX || ''
  if (!enabled) return null
  if (!host || !user || !pass || to.length === 0) return null
  return { host, port, secure, auth: { user, pass }, to, cc, bcc, from, subjectPrefix }
}

async function sendSubmissionEmail(sub) {
  const cfg = mailConfig()
  if (!cfg) return
  const transporter = nodemailer.createTransport({ host: cfg.host, port: cfg.port, secure: cfg.secure, auth: cfg.auth })
  const users = await readUsersStore()
  const userEmails = users.map(u => (u.email || '').trim()).filter(Boolean)
  const allRecipients = Array.from(new Set([...(cfg.to || []), ...(cfg.cc || []), ...(cfg.bcc || []), ...userEmails]))
  const title = ((cfg.subjectPrefix || '') + ' Шинэ захиалга ирлээ').trim()
  const loc = sub.locationText || (sub.lat != null && sub.lng != null ? `${sub.lat}, ${sub.lng}` : '')
  const mapsUrl = sub.lat != null && sub.lng != null
    ? `https://www.google.com/maps/search/?api=1&query=${sub.lat},${sub.lng}`
    : (loc ? `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(loc)}` : '')
  const text = `Огноо: ${new Date(sub.createdAt).toLocaleString()}
Байршил: ${loc}
Утас: ${sub.phone}
Map: ${mapsUrl}`
  const html = `<div>
    <h3>${title}</h3>
    <p><strong>Огноо:</strong> ${new Date(sub.createdAt).toLocaleString()}</p>
    <p><strong>Байршил:</strong> ${loc}</p>
    <p><strong>Утас:</strong> ${sub.phone}</p>
    ${mapsUrl ? `<p><a href="${mapsUrl}" target="_blank">Google Maps</a></p>` : ''}
  </div>`
  const placeholderTo = cfg.to && cfg.to.length ? cfg.to[0] : cfg.from
  await transporter.sendMail({ from: cfg.from, to: placeholderTo, bcc: allRecipients, subject: title, text, html })
}

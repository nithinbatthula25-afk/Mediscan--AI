'use strict';
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
if (!JWT_SECRET || !DATABASE_URL) {
  console.error('Missing required environment variables: DATABASE_URL and JWT_SECRET');
  process.exit(1);
}
const pool = new Pool({ connectionString: DATABASE_URL, ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false });
app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({ origin: process.env.ALLOWED_ORIGIN ? process.env.ALLOWED_ORIGIN.split(',') : true }));
app.use(express.json({ limit: '1mb' }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 250, standardHeaders: 'draft-7', legacyHeaders: false }));
app.get('/api/health', (_req, res) => res.json({ ok: true, service: 'MediScan AI API' }));

function tokenFor(user) {
  return jwt.sign({ sub: String(user.id), role: user.role, userId: user.user_id }, JWT_SECRET, { expiresIn: '12h', issuer: 'mediscan-ai' });
}
async function auth(req, res, next) {
  try {
    const raw = req.headers.authorization || '';
    if (!raw.startsWith('Bearer ')) return res.status(401).json({ error: 'Please sign in.' });
    const payload = jwt.verify(raw.slice(7), JWT_SECRET, { issuer: 'mediscan-ai' });
    const { rows } = await pool.query('SELECT id,user_id,name,mobile,location,role,status,hospital_name FROM users WHERE id=$1', [payload.sub]);
    if (!rows[0] || rows[0].status !== 'active') return res.status(401).json({ error: 'Account is unavailable.' });
    req.user = rows[0]; next();
  } catch { return res.status(401).json({ error: 'Session expired. Please sign in again.' }); }
}
const roles = (...allowed) => (req, res, next) => allowed.includes(req.user.role) ? next() : res.status(403).json({ error: 'You do not have permission for this action.' });
const clean = v => String(v ?? '').trim();

app.post('/api/auth/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 12 }), async (req,res) => {
  const { userId, password } = req.body || {};
  if (!clean(userId) || !password) return res.status(400).json({ error: 'Enter User ID and password.' });
  const { rows } = await pool.query('SELECT * FROM users WHERE lower(user_id)=lower($1)', [clean(userId)]);
  const u = rows[0];
  if (!u || !(await bcrypt.compare(password, u.password_hash))) return res.status(401).json({ error: 'User ID or password is incorrect.' });
  if (u.status !== 'active') return res.status(403).json({ error: u.status === 'pending' ? 'Admin approval is pending.' : 'This account is blocked.' });
  const safe = { id:u.id, user_id:u.user_id, name:u.name, mobile:u.mobile, location:u.location, role:u.role, hospital_name:u.hospital_name };
  res.json({ token: tokenFor(u), user: safe });
});
app.post('/api/auth/register', async (req,res) => {
  const { userId,password,name,mobile,location } = req.body || {};
  if (!clean(userId) || !password || password.length < 8 || !clean(name) || !clean(mobile)) return res.status(400).json({ error: 'User ID, name, mobile and password (8+ characters) are required.' });
  const count = await pool.query("SELECT COUNT(*)::int AS n FROM users WHERE role='customer' AND status <> 'blocked'");
  if (count.rows[0].n >= 30) return res.status(409).json({ error: 'Customer account limit reached.' });
  try {
    const hash = await bcrypt.hash(password, 12);
    const r = await pool.query("INSERT INTO users(user_id,password_hash,name,mobile,location,role,status) VALUES($1,$2,$3,$4,$5,'customer','active') RETURNING id,user_id,name,mobile,location,role", [clean(userId),hash,clean(name),clean(mobile),clean(location)]);
    res.status(201).json({ user:r.rows[0], token:tokenFor({ ...r.rows[0], id:r.rows[0].id }) });
  } catch (e) { if (e.code==='23505') return res.status(409).json({error:'That User ID is already used.'}); throw e; }
});
app.post('/api/hospitals/register', async (req,res) => {
  const { userId,password,name,mobile,location,hospitalName } = req.body || {};
  if (![userId,password,name,mobile,location,hospitalName].every(v=>clean(v)) || password.length<8) return res.status(400).json({error:'Complete all fields. Password must be at least 8 characters.'});
  const c=await pool.query("SELECT COUNT(*)::int AS n FROM users WHERE role='hospital' AND status <> 'blocked'");
  if(c.rows[0].n>=20) return res.status(409).json({error:'Hospital registration limit (20) reached.'});
  try { const hash=await bcrypt.hash(password,12); await pool.query("INSERT INTO users(user_id,password_hash,name,mobile,location,hospital_name,role,status) VALUES($1,$2,$3,$4,$5,$6,'hospital','pending')",[clean(userId),hash,clean(name),clean(mobile),clean(location),clean(hospitalName)]); res.status(201).json({message:'Registration submitted. Wait for admin approval.'}); }
  catch(e){if(e.code==='23505')return res.status(409).json({error:'That User ID is already used.'});throw e;}
});
app.get('/api/me',auth,(req,res)=>res.json({user:req.user}));
app.get('/api/medicines',auth,async(req,res)=>{const q=`%${clean(req.query.q)}%`;const {rows}=await pool.query("SELECT id,brand_name,generic_name,composition,strength,form,manufacturer,uses,price,stock,verified FROM medicines WHERE ($1='%%' OR brand_name ILIKE $1 OR generic_name ILIKE $1 OR composition ILIKE $1) ORDER BY verified DESC,brand_name LIMIT 60",[q]);res.json({medicines:rows});});
app.post('/api/orders',auth,roles('customer','hospital'),async(req,res)=>{const {medicineId,medicineText,quantity,notes}=req.body||{};const qty=Number(quantity);if(!Number.isInteger(qty)||qty<1||qty>500)return res.status(400).json({error:'Enter a valid quantity.'});let med=null;if(medicineId){const r=await pool.query('SELECT id,brand_name FROM medicines WHERE id=$1',[medicineId]);med=r.rows[0];if(!med)return res.status(404).json({error:'Medicine not found.'});}const label=med?med.brand_name:clean(medicineText);if(!label)return res.status(400).json({error:'Choose or enter a medicine.'});const code='MS'+crypto.randomBytes(5).toString('hex').toUpperCase();const {rows}=await pool.query('INSERT INTO orders(order_code,customer_id,hospital_id,medicine_id,medicine_text,quantity,notes) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *',[code,req.user.role==='customer'?req.user.id:null,req.user.role==='hospital'?req.user.id:null,med?.id||null,label,qty,clean(notes)]);res.status(201).json({order:rows[0]});});
app.get('/api/orders',auth,async(req,res)=>{let sql='SELECT o.*,u.name AS customer_name,h.hospital_name FROM orders o LEFT JOIN users u ON u.id=o.customer_id LEFT JOIN users h ON h.id=o.hospital_id';let args=[];if(req.user.role==='hospital'){sql+=' WHERE o.hospital_id=$1';args=[req.user.id];}else if(req.user.role==='customer'){sql+=' WHERE o.customer_id=$1';args=[req.user.id];}else if(req.user.role==='delivery'){sql+=" WHERE o.delivery_id=$1 OR (o.delivery_id IS NULL AND o.status='Ready for delivery')";args=[req.user.id];}else if(!['admin','shop'].includes(req.user.role))return res.status(403).json({error:'Not allowed.'});sql+=' ORDER BY o.created_at DESC LIMIT 200';const {rows}=await pool.query(sql,args);res.json({orders:rows});});
app.get('/api/admin/overview',auth,roles('admin'),async(req,res)=>{const q=await pool.query("SELECT COUNT(*) FILTER(WHERE role='customer' AND status='active')::int AS normal_users, COUNT(*) FILTER(WHERE role='hospital' AND status<>'blocked')::int AS hospitals, COUNT(*) FILTER(WHERE role='hospital' AND status='pending')::int AS pending_hospitals FROM users");const o=await pool.query('SELECT COUNT(*)::int AS total_orders FROM orders');const m=await pool.query('SELECT COUNT(*)::int AS medicine_count FROM medicines');res.json({...q.rows[0],...o.rows[0],...m.rows[0]});});
app.get('/api/admin/users',auth,roles('admin'),async(req,res)=>{const role=['customer','hospital','shop','delivery'].includes(req.query.role)?req.query.role:'customer';const {rows}=await pool.query('SELECT id,user_id,name,mobile,location,role,status,hospital_name,created_at FROM users WHERE role=$1 ORDER BY created_at DESC',[role]);res.json({users:rows});});
app.post('/api/admin/users',auth,roles('admin'),async(req,res)=>{const {userId,password,name,mobile,location,role}=req.body||{};if(!['shop','delivery','customer'].includes(role)||!clean(userId)||!password||password.length<8||!clean(name)||!clean(mobile))return res.status(400).json({error:'Valid role, User ID, name, mobile and 8+ character password required.'});const hash=await bcrypt.hash(password,12);try{const {rows}=await pool.query("INSERT INTO users(user_id,password_hash,name,mobile,location,role,status) VALUES($1,$2,$3,$4,$5,$6,'active') RETURNING id,user_id,name,mobile,location,role,status",[clean(userId),hash,clean(name),clean(mobile),clean(location),role]);res.status(201).json({user:rows[0]});}catch(e){if(e.code==='23505')return res.status(409).json({error:'User ID already exists.'});throw e;}});
app.patch('/api/admin/users/:id',auth,roles('admin'),async(req,res)=>{const {status}=req.body||{};if(!['active','blocked','pending'].includes(status))return res.status(400).json({error:'Invalid status.'});const {rows}=await pool.query('UPDATE users SET status=$1 WHERE id=$2 AND role<>\'admin\' RETURNING id,user_id,status',[status,req.params.id]);if(!rows[0])return res.status(404).json({error:'User not found.'});res.json({user:rows[0]});});
app.delete('/api/admin/users/:id',auth,roles('admin'),async(req,res)=>{const r=await pool.query("DELETE FROM users WHERE id=$1 AND role<>'admin' RETURNING id",[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'User not found.'});res.json({ok:true});});
app.post('/api/admin/medicines',auth,roles('admin','shop'),async(req,res)=>{const b=req.body||{};if(!clean(b.brandName)||!clean(b.genericName)||!clean(b.composition)||!clean(b.strength)||!clean(b.form))return res.status(400).json({error:'Brand, generic name, composition, strength and form are required.'});const {rows}=await pool.query('INSERT INTO medicines(brand_name,generic_name,composition,strength,form,manufacturer,uses,price,stock,verified) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *',[clean(b.brandName),clean(b.genericName),clean(b.composition),clean(b.strength),clean(b.form),clean(b.manufacturer),clean(b.uses),b.price===''||b.price==null?null:Number(b.price),Math.max(0,Number(b.stock)||0),Boolean(b.verified)]);res.status(201).json({medicine:rows[0]});});
app.patch('/api/admin/orders/:id',auth,roles('admin','shop','delivery'),async(req,res)=>{const allowed=['Received','Processing','Ready for delivery','Assigned','Delivered','Cancelled'];const {status,deliveryId}=req.body||{};if(!allowed.includes(status))return res.status(400).json({error:'Invalid order status.'});const {rows}=await pool.query('UPDATE orders SET status=$1,delivery_id=COALESCE($2,delivery_id) WHERE id=$3 RETURNING *',[status,deliveryId||null,req.params.id]);if(!rows[0])return res.status(404).json({error:'Order not found.'});res.json({order:rows[0]});});
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'Server error. Please try again later.'});});
app.listen(PORT,()=>console.log(`MediScan AI API listening on ${PORT}`));

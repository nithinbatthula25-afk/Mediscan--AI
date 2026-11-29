'use strict';
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
(async()=>{
  if(!process.env.DATABASE_URL||!process.env.ADMIN_USER_ID||!process.env.ADMIN_PASSWORD||!process.env.JWT_SECRET) throw new Error('Set DATABASE_URL, ADMIN_USER_ID, ADMIN_PASSWORD and JWT_SECRET first.');
  if(process.env.ADMIN_PASSWORD.length<12) throw new Error('ADMIN_PASSWORD must be at least 12 characters.');
  const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==='production'?{rejectUnauthorized:false}:false});
  try { const hash=await bcrypt.hash(process.env.ADMIN_PASSWORD,12); await pool.query("INSERT INTO users(user_id,password_hash,name,mobile,role,status) VALUES($1,$2,'MediScan Administrator','0000000000','admin','active') ON CONFLICT(user_id) DO UPDATE SET password_hash=EXCLUDED.password_hash,role='admin',status='active'",[process.env.ADMIN_USER_ID,hash]); console.log('Admin account created/updated. Store its credentials safely.'); } finally { await pool.end(); }
})().catch(e=>{console.error(e.message);process.exit(1)});

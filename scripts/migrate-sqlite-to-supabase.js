require('dotenv').config();

const Database = require('better-sqlite3');
const { createClient } = require('@supabase/supabase-js');
const ws = require('ws');
const path = require('path');

const source = new Database(process.env.DATABASE_PATH || path.join(__dirname, '..', 'attend.db'), { readonly: true });
const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
  realtime: { transport: ws }
});

const tables = ['lecturers', 'students', 'courses', 'sessions', 'attendance_records', 'audit_log'];

async function migrate() {
  for (const table of tables) {
    const rows = source.prepare(`SELECT * FROM ${table}`).all().map(row => {
      if (table === 'audit_log' && typeof row.details === 'string') {
        try { row.details = JSON.parse(row.details); } catch { row.details = {}; }
      }
      return row;
    });
    if (!rows.length) continue;
    const { error } = await supabase.from(table).upsert(rows, { onConflict: 'id' });
    if (error) throw new Error(`${table}: ${error.message}`);
    console.log(`Migrated ${rows.length} ${table} record(s).`);
  }
}

migrate().finally(() => source.close());

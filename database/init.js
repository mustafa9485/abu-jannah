const pool = require('./db');
const fs = require('fs');
const path = require('path');

async function initializeDatabase() {
  const schema = fs.readFileSync(
    path.join(__dirname, 'schema.sql'),
    'utf8'
  );

  await pool.query(schema);
  console.log('Database tables initialized successfully');
}

module.exports = initializeDatabase;

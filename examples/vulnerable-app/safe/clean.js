// Safe JS fixture — must produce 0 findings
export function queryUser(db, email) {
  return db.query('SELECT * FROM users WHERE email = $1', [email]);
}

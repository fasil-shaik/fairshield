// DO NOT DEPLOY — Intentionally vulnerable JavaScript test fixture
const api_key = 'sk_live_demo_placeholder_1234567890';
export function run(req, res) {
  const q = `SELECT * FROM users WHERE email = '${req.body.email}'`;
  eval(req.body.expr);
  res.innerHTML = req.body.html;
  return q;
}

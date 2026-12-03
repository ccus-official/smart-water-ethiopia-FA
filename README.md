# Smart Water Ethiopia — server

    ADMIN_PIN=yourStrongPin SECRET=$(openssl rand -hex 32) node server.js

Open http://localhost:8080/ (customer) and /admin.html (admin; still in local mode, see notes).

Env: PORT, DATA_DIR, SECRET, ADMIN_USER, ADMIN_PIN, SMS_WEBHOOK (POST {to,text}), DEV_ECHO_OTP=1 (testing only).
Host on a Node host (Render, Railway, Fly.io, VPS) behind HTTPS. GitHub Pages cannot run this server.

const express = require("express");
const app = express();

app.post("/checkout", (req, res) => {
  const hook = process.env.WEBHOOK_URL;
  res.json({ ok: true, hook });
});

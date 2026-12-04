// Code node in the n8n workflow: turns a NetSentry alert into a Telegram message.
const icons = { info: 'ℹ️', low: '🟢', medium: '🟡', high: '🔴', critical: '🚨' };

return $input.all().map(item => {
  // the Webhook node puts the JSON payload under "body"
  const a = item.json.body || item.json;
  const sev = String(a.severity || 'info').toLowerCase();

  const lines = [
    `${icons[sev] || '⚠️'} NetSentry [${sev.toUpperCase()}]`,
    '',
    a.title,
    a.description,
    '',
  ];
  if (a.src_ip) lines.push(`Source IP: ${a.src_ip}`);
  if (a.src_mac) lines.push(`Source MAC: ${a.src_mac}`);
  if (a.dst_ip) lines.push(`Target IP: ${a.dst_ip}`);
  lines.push(`Sensor: ${a.sensor}`);
  lines.push(`Time: ${a.timestamp}`);

  return {
    json: {
      ...a,
      severity: sev,
      is_critical: sev === 'high' || sev === 'critical',
      message: lines.join('\n'),
    },
  };
});

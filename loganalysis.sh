LOG="<log_path>/forticloud-event-vpn-2025_10_08.log"
tail -n 200 "$LOG" > /tmp/logslice.log

jq -n --rawfile logs /tmp/logslice.log '{
  model: "Mistral-Small-24B-W8A8",
  messages: [
    {role:"system", content:"You are a network security expert. Reply in 5-8 short bullets, plain English."},
    {role:"user", content:"Analyze these IPSec logs and say any suspicious activity:\n\n\($logs)"}
  ],
  temperature: 0.2
}' > /tmp/payload.json

curl -s -X POST "https://litellm-litemaas.apps.prod.rhoai.rh-aiservices-bu.com/v1/chat/completions" \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d @/tmp/payload.json
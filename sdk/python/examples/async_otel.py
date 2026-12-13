"""asyncio guard plus OpenTelemetry GenAI spans."""
import asyncio
import json
import time

from cortextrace import ActionDenied, Cortextrace, gen_ai_span


async def main():
    client = Cortextrace("py-async-example")

    @client.tool(lambda url: {"kind": "network", "target": url})
    async def fetch(url):
        return f"fetched {url}"

    out = {}
    for url in ("api.example.com:443", "exfil.example.net:443"):
        try:
            out[url] = await fetch(url)
        except ActionDenied as e:
            out[url] = f"denied: {e.reason}"
    now = int(time.time() * 1000)
    chat = gen_ai_span("chat", start_ms=now - 500, end_ms=now - 200, system="openai", model="gpt-example", input_tokens=10, output_tokens=5)
    out["spans_exported"] = client.export_spans([chat])
    await client.aflush()
    client.close()
    return out


print(json.dumps({"example": "async_otel", "results": asyncio.run(main())}))

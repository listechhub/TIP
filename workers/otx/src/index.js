export default {
  async fetch(request, env) {
    // CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type",
        },
      });
    }

    const url = new URL(request.url);
    const indicator = url.searchParams.get("indicator");

    if (!indicator) {
      return new Response(JSON.stringify({ error: "Missing indicator" }), {
        status: 400,
        headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
      });
    }

    // OTX API call (simplified example; you'll add type detection later)
    const otxUrl = `https://otx.alienvault.com/api/v1/indicators/domain/${indicator}/general`;

    try {
      const resp = await fetch(otxUrl, {
        headers: { "X-OTX-API-KEY": env.OTX_API_KEY },
      });
      const data = await resp.json();

      return new Response(JSON.stringify(data), {
        headers: {
          "Content-Type": "application/json",
          "Access-Control-Allow-Origin": "*",
        },
      });
    } catch (err) {
      return new Response(JSON.stringify({ error: err.message }), {
        status: 500,
        headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" },
      });
    }
  },
};

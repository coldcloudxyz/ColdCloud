export default {
  async fetch(request, env) {
    const response = await env.ASSETS.fetch(request);
    const contentType = response.headers.get("content-type") || "";
    if (!contentType.includes("text/html")) return response;

    // Keep this visual preview isolated from the live ColdCloud API.
    const html = (await response.text()).replaceAll(
      "https://api.usecoldcloud.xyz",
      "https://preview-api.invalid"
    );
    return new Response(html, {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers
    });
  }
};

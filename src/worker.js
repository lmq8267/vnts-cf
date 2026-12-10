// Cloudflare Worker entry for VNT WebSocket relay backed by Durable Object
// Module syntax is required for Durable Objects.
import { RelayRoom } from "./worker/relay_room.js";

export { RelayRoom };

// Durable Object 内无法稳定读取 request.cf，因此先在 Worker 入口把客户端地理位置
// 复制到自定义请求头再转发。先删除同名头，防止客户端自己伪造地区信息。
// 值统一用 encodeURIComponent 编码，避免城市名里的非 ASCII 字符写入请求头时报错。
function withGeoHeaders(request) {
  const headers = new Headers(request.headers);
  const fields = {
    "x-cf-country": request.cf && request.cf.country,
    "x-cf-region": request.cf && request.cf.region,
    "x-cf-city": request.cf && request.cf.city,
    "x-cf-colo": request.cf && request.cf.colo,
  };
  for (const [name, value] of Object.entries(fields)) {
    headers.delete(name);
    if (value) headers.set(name, encodeURIComponent(String(value)));
  }
  return new Request(request, { headers });
}

export default {
  async fetch(request, env, ctx) {
    // 自动设置全局环境变量，让logger能够读取
    if (typeof globalThis !== "undefined") {
      globalThis.env = env;
    }
    const url = new URL(request.url);
    const { pathname, searchParams } = url;
    
    // Durable Object 地理位置提示配置
    const options = env.LOCATION_HINT ? { locationHint: env.LOCATION_HINT } : {};

    // WS_PATH 允许写成 "vnt" 或 "/vnt"，这里统一成带一个前导斜杠的形式
    const wsPath =
      "/" + (env.WS_PATH || "vnt").replace(/^\/+/, "");
    if (pathname === wsPath || pathname === wsPath + "/") {
      // Upgrade 头的值按 RFC 7230 是大小写不敏感的 token，部分客户端/代理会发
      // "WebSocket" 而不是全小写，严格比较会把正常握手拒成 400。
      const upgrade = (request.headers.get("Upgrade") || "").toLowerCase();
      if (upgrade !== "websocket") {
        return new Response("Expected WebSocket upgrade", { status: 400 });
      }

      const roomId = searchParams.get("room") || "default";
      const roomStub = env.RELAY_ROOM.get(env.RELAY_ROOM.idFromName(roomId), options);
      return roomStub.fetch(withGeoHeaders(request));
    }

    // 健康检查转发到 RelayRoom
    if (pathname === "/test") {
      const roomId = searchParams.get("room") || "default";
      const roomStub = env.RELAY_ROOM.get(env.RELAY_ROOM.idFromName(roomId), options);
      return roomStub.fetch(request);
    }

    // 添加设备列表查询端点
    if (pathname === "/room") {
      const roomId = searchParams.get("room") || "default";
      const roomStub = env.RELAY_ROOM.get(env.RELAY_ROOM.idFromName(roomId), options);
      return roomStub.fetch(request);
    }

    // 添加日志端点
    if (pathname === "/log" || pathname === "/log/clear") {
      // 检查是否启用了日志密码  
      if (!env.LOG_PASSWORD || env.LOG_PASSWORD.trim() === "") {  
        return new Response("Not found", { status: 404 });  
      }
      const roomId = searchParams.get("room") || "default";
      const roomStub = env.RELAY_ROOM.get(env.RELAY_ROOM.idFromName(roomId), options);
      return roomStub.fetch(request);
    }

    return new Response("Not found", { status: 404 });
  },
};

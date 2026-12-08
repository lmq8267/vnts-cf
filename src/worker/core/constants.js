// VNT 协议常量定义
export const PROTOCOL = {
  SERVICE: 1, // 修正
  ERROR: 2,
  CONTROL: 3, // 修正
  IPTURN: 4,
  OTHERTURN: 5,
};

export const TRANSPORT_PROTOCOL = {
  // Service 协议（服务端交互）
  RegistrationRequest: 1,
  RegistrationResponse: 2,
  PullDeviceList: 3,
  PushDeviceList: 4,
  HandshakeRequest: 5,
  HandshakeResponse: 6,
  SecretHandshakeRequest: 7,
  SecretHandshakeResponse: 8,
  ClientStatusInfo: 9,

  // Control 协议（客户端控制）
  Ping: 1,
  Pong: 2,
  PunchRequest: 3,
  PunchResponse: 4,
  AddrRequest: 5,
  AddrResponse: 6,

  ErrorResponse: 10,
};

// IpTurn 的上层协议号（与 vnt 客户端 vnt/src/protocol/ip_turn_packet.rs 保持一致）
// 注意：不是 1/2/3，1/2/3 是 SERVICE/CONTROL 的传输号，混用会导致 IP 包被误判。
export const IP_TURN_TRANSPORT_PROTOCOL = {
  Ipv4: 4,
  WGIpv4: 5,
  Ipv4Broadcast: 201,
};

// 错误消息常量 - 与vnts保持一致
export const ERROR_MESSAGES = {
  TOKEN_ERROR: "Token Error",
  DISCONNECT: "Disconnect",
  ADDRESS_EXHAUSTED: "Address Exhausted",
  IP_ALREADY_EXISTS: "Ip Already Exists",
  INVALID_IP: "Invalid Ip",
  NO_KEY: "No Key",
  REGISTRATION_FAILED: "Registration failed",
  DECRYPTION_FAILED: "Decryption failed",
  INVALID_PACKET_SEQUENCE: "Invalid packet sequence",
  NO_CONTEXT: "No context",
  SECRET_HANDSHAKE_FAILED: "Secret handshake failed",
  NO_RSA_CIPHER: "No RSA cipher configured",
  INVALID_HANDSHAKE_REQUEST: "Invalid handshake request",
};

// 错误码映射 - 与vnts保持一致
export const ERROR_CODES = {
  TOKEN_ERROR: 1,
  DISCONNECT: 2,
  ADDRESS_EXHAUSTED: 3,
  IP_ALREADY_EXISTS: 4,
  INVALID_IP: 5,
  NO_KEY: 6,
};

export const PACKET_HEADER_SIZE = 12;
export const ENCRYPTION_RESERVED = 16;
export const MAGIC = 0x76774e54; // "vwtN" - VNT magic number

// 新增：快速转发协议类型
// 注意 transport 用 4（Ipv4），不是 SERVICE 的 1，写错会漏转发所有 IPv4 数据
export const FAST_FORWARD_PROTOCOLS = {
  IPTURN_IPV4: {
    protocol: PROTOCOL.IPTURN,
    transport: IP_TURN_TRANSPORT_PROTOCOL.Ipv4,
  },
};

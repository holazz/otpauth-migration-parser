import { Buffer } from 'node:buffer'
import process from 'node:process'
import { URL } from 'node:url'
import c from 'picocolors'
import protobuf from 'protobufjs'

// ---------- Base32 编码（RFC 4648，无填充）----------
function base32Encode(data: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = 0
  let value = 0
  let output = ''

  for (let i = 0; i < data.length; i++) {
    value = (value << 8) | data[i]
    bits += 8
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) {
    output += alphabet[(value << (5 - bits)) & 31]
  }
  return output
}

// ---------- Protocol Buffers 定义（内嵌）----------
const protoDefinition = `
syntax = "proto3";

message MigrationPayload {
  enum Algorithm {
    ALGORITHM_UNSPECIFIED = 0;
    ALGORITHM_SHA1 = 1;
    ALGORITHM_SHA256 = 2;
    ALGORITHM_SHA512 = 3;
    ALGORITHM_MD5 = 4;
  }

  enum DigitCount {
    DIGIT_COUNT_UNSPECIFIED = 0;
    DIGIT_COUNT_SIX = 1;
    DIGIT_COUNT_EIGHT = 2;
  }

  enum OtpType {
    OTP_TYPE_UNSPECIFIED = 0;
    OTP_TYPE_HOTP = 1;
    OTP_TYPE_TOTP = 2;
  }

  message OtpParameters {
    bytes secret = 1;
    string name = 2;
    string issuer = 3;
    Algorithm algorithm = 4;
    DigitCount digits = 5;
    OtpType type = 6;
    int64 counter = 7;
  }

  repeated OtpParameters otp_parameters = 1;
  int32 version = 2;
  int32 batch_size = 3;
  int32 batch_index = 4;
}
`

// ---------- 解析迁移链接 ----------
async function parseMigrationLink(link: string) {
  // 1. 解析 URL，获取 data 参数
  const url = new URL(link)
  const dataParam = url.searchParams.get('data')
  if (!dataParam) {
    throw new Error('Missing "data" parameter in URL')
  }

  // 2. 处理 URL 安全 Base64 -> 标准 Base64
  let base64 = dataParam.replace(/-/g, '+').replace(/_/g, '/')
  // 补充填充（Base64 长度应为 4 的倍数）
  const pad = base64.length % 4
  if (pad)
    base64 += '='.repeat(4 - pad)

  // 3. Base64 解码为 Buffer
  const buffer = Buffer.from(base64, 'base64')

  // 4. 加载 Protobuf 并解码
  const root = protobuf.Root.fromJSON(protobuf.parse(protoDefinition).root)
  const MigrationPayload = root.lookupType('MigrationPayload')
  const errMsg = MigrationPayload.verify(buffer)
  if (errMsg)
    throw new Error(`Invalid payload: ${errMsg}`)

  const payload = MigrationPayload.decode(buffer)
  // 转换为普通对象以便访问
  const plainPayload = MigrationPayload.toObject(payload, {
    longs: String,
    enums: String,
    bytes: String, // 这会变成 base64 字符串，我们稍后手动处理
  })

  return plainPayload
}

// ---------- 辅助函数：将枚举值转为可读字符串 ----------
function algorithmToString(alg: string): string {
  const map: Record<string, string> = {
    ALGORITHM_SHA1: 'SHA1',
    ALGORITHM_SHA256: 'SHA256',
    ALGORITHM_SHA512: 'SHA512',
    ALGORITHM_MD5: 'MD5',
  }
  return map[alg] || alg
}

function digitsToString(d: string): string {
  const map: Record<string, string> = {
    DIGIT_COUNT_SIX: '6',
    DIGIT_COUNT_EIGHT: '8',
  }
  return map[d] || '?'
}

function typeToString(t: string): string {
  const map: Record<string, string> = {
    OTP_TYPE_HOTP: 'HOTP',
    OTP_TYPE_TOTP: 'TOTP',
  }
  return map[t] || t
}

async function run() {
  const args = process.argv.slice(2)
  const link = args[0]

  if (!link) {
    console.error(c.red('请提供迁移链接作为参数。'))
    console.error('用法: pnpm dev "otpauth-migration://offline?data=..."')
    process.exit(1)
  }

  try {
    const payload = await parseMigrationLink(link)

    // 输出元数据
    console.log(c.bold('迁移元数据:'))
    console.log(`  版本: ${payload.version ?? 1}`)
    console.log(`  批次大小: ${payload.batchSize ?? 1}`)
    console.log(`  批次索引: ${payload.batchIndex ?? 0}`)
    console.log()

    // 输出账户列表
    const params = payload.otpParameters || []
    if (params.length === 0) {
      console.log(c.yellow('没有找到任何账户。'))
      return
    }

    console.log(c.bold(`找到 ${params.length} 个账户：\n`))

    params.forEach((param: any, idx: number) => {
      console.log(c.cyan(c.bold(`账户 #${idx + 1}:`)))

      // 名称
      const name = param.name || '<未命名>'
      console.log(`  ${c.green('名称:')}    ${c.white(name)}`)

      // 发行者
      if (param.issuer) {
        console.log(`  ${c.green('发行者:')}  ${c.white(param.issuer)}`)
      }

      // 密钥：需要将 base64 字符串转回字节再转 Base32
      if (param.secret) {
        // protobufjs 的 bytes 字段在 toObject 中默认返回 base64 字符串
        const secretBytes = Buffer.from(param.secret as string, 'base64')
        const secretBase32 = base32Encode(secretBytes)
        console.log(`  ${c.green('密钥:')}    ${c.yellow(secretBase32)}`)
      }
      else {
        console.log(`  ${c.red('密钥:')}    缺失`)
      }

      // 类型
      const otpType = param.type ? typeToString(param.type) : 'TOTP'
      console.log(`  ${c.green('类型:')}    ${c.white(otpType)}`)

      // 算法
      const alg = param.algorithm ? algorithmToString(param.algorithm) : 'SHA1'
      console.log(`  ${c.green('算法:')}    ${c.white(alg)}`)

      // 位数
      const digits = param.digits ? digitsToString(param.digits) : '6'
      console.log(`  ${c.green('位数:')}    ${c.white(digits)}`)

      // 如果是 HOTP，显示计数器
      if (otpType === 'HOTP' && param.counter !== undefined) {
        console.log(`  ${c.green('计数器:')}  ${c.white(param.counter)}`)
      }

      console.log()
    })
  }
  catch (err: any) {
    console.error(c.red('解析失败:'), err.message)
    process.exit(1)
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  run()
}

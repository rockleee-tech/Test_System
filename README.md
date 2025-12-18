# 电子女友系统 - 启动和修改指南

## 一、系统简介

这是一个基于微信个人小号的智能电子女友系统，采用最先进的AI技术和微信接入方案，支持多模态交互（文本、语音、图像）。

### 核心技术栈
- **后端框架**：NestJS + TypeScript
- **微信接入**：Wechaty + padlocal puppet
- **AI模型**：GPT-4o、Claude 3、通义千问、文心一言
- **数据库**：MongoDB + Redis + Pinecone向量数据库
- **实时通信**：WebSocket + MQTT

## 二、系统启动步骤

### 1. 环境准备
确保你的系统已安装以下软件：
- **Node.js 18+**：[下载地址](https://nodejs.org/)
- **MongoDB**：本地或远程MongoDB数据库
- **Redis**：本地或远程Redis服务
- **微信个人小号**：用于登录的微信个人账号

### 2. 配置文件修改
编辑项目根目录下的 `.env` 文件，配置必要的API密钥：

```env
# 基础配置
PORT=3000
NODE_ENV=development

# MongoDB配置
MONGODB_URI=mongodb://localhost:27017/girlfriend

# Redis配置
REDIS_URL=redis://localhost:6379

# 微信配置
WECHAT_NAME=电子女友
WECHAT_PUPPET=padlocal
PADLOCAL_TOKEN=your-padlocal-token-here

# AI配置
AI_MODEL=openai
OPENAI_API_KEY=your-openai-api-key-here

# 向量数据库配置（可选）
PINECONE_API_KEY=your-pinecone-api-key-here
```

### 3. 安装依赖
在项目根目录执行：
```bash
npm install
```

### 4. 启动应用

#### 开发模式（推荐）
```bash
npm run start:dev
```

#### 生产模式
```bash
npm run build
npm run start:prod
```

### 5. 微信登录

启动成功后，终端会显示微信登录二维码：
```
微信机器人已启动，等待扫码登录...
扫码登录链接: https://login.weixin.qq.com/l/xxxxxxxxxx
```

使用微信个人小号扫描二维码，登录成功后终端会显示：
```
微信登录成功: [你的微信昵称]
```

### 6. 开始使用

登录成功后，你的微信个人小号会自动回复收到的消息，支持：
- **文本消息**：直接智能回复
- **语音消息**：自动转文字并回复
- **图像消息**：理解图像内容并回复

## 三、系统修改方法

### 1. 代码结构说明

```
├── src/
│   ├── ai/              # AI服务模块
│   ├── chat/            # 聊天记录模块
│   ├── mqtt/            # MQTT服务模块
│   ├── user/            # 用户管理模块
│   ├── vector/          # 向量数据库模块
│   ├── voice/           # 语音处理模块
│   ├── wechat/          # 微信服务模块
│   ├── app.module.ts    # 主模块
│   └── main.ts          # 入口文件
├── .env                 # 环境配置文件
└── package.json         # 项目配置文件
```

### 2. 配置修改

#### 修改AI模型
编辑 `.env` 文件中的 `AI_MODEL` 字段：
```env
# 可选值：openai, claude, tongyi, wenxin, default
AI_MODEL=claude
```

#### 修改微信配置
编辑 `.env` 文件中的微信相关配置：
```env
WECHAT_NAME=我的专属女友
WECHAT_PUPPET=padlocal
PADLOCAL_TOKEN=your-new-token-here
```

#### 修改AI性格
编辑 `src/ai/ai.service.ts` 中的系统提示词：
```typescript
// 找到API调用方法中的system消息
{
  role: 'system',
  content: '你是一个活泼可爱的电子女友，总是用甜美的语气和男朋友聊天...' // 修改这里
}
```

### 3. 功能修改

#### 添加新的消息类型支持
修改 `src/wechat/wechat.service.ts` 中的 `handleMessage` 方法：
```typescript
// 示例：添加视频消息处理
else if (message.type() === this.bot.Message.Type.Video) {
  console.log(`收到视频消息: [${fromName}]`);
  
  // 保存消息记录
  await this.chatService.saveMessage({
    sender: fromName,
    receiver: toName,
    content: '[视频消息]',
    source: 'wechat',
  });
  
  // 回复视频消息
  const reply = `${fromName}，你发了一段视频给我呢~ 我已经收到啦！`;
  await from.say(reply);
}
```

#### 修改语音合成声音
编辑 `src/voice/voice.service.ts` 中的 `textToSpeech` 方法：
```typescript
// 修改voice参数
const response = await axios.post(
  'https://api.openai.com/v1/audio/speech',
  {
    model: 'tts-1',
    voice: 'shimmer', // 可选：alloy, echo, fable, onyx, nova, shimmer
    input: text,
    speed: 1.0,
  },
  // ...
);
```

#### 添加定时消息
编辑 `src/ai/ai.service.ts` 中的 `checkScheduledMessages` 方法：
```typescript
// 添加新的定时消息
if (hour === 12 && minute === 0) {
  return `亲爱的${userName}，中午好呀~ 记得按时吃午饭哦！🍚`;
}

if (hour === 22 && minute === 30) {
  return `亲爱的${userName}，时间不早了，要早点休息哦~ 晚安，好梦！😴`;
}
```

### 4. 添加新功能

#### 示例：添加天气查询

1. 安装天气API依赖：
```bash
npm install openweathermap-api-node
```

2. 创建天气服务：
```typescript
// src/weather/weather.service.ts
import { Injectable } from '@nestjs/common';
import OpenWeatherMap from 'openweathermap-api-node';

@Injectable()
export class WeatherService {
  private weather: OpenWeatherMap;
  
  constructor() {
    this.weather = new OpenWeatherMap({
      apiKey: process.env.OPENWEATHER_API_KEY,
      units: 'metric',
      language: 'zh_cn',
    });
  }
  
  async getWeather(city: string) {
    const data = await this.weather.getCurrentWeatherByCityName(city);
    return {
      city: data.name,
      temperature: data.main.temp,
      description: data.weather[0].description,
      humidity: data.main.humidity,
      windSpeed: data.wind.speed,
    };
  }
}
```

3. 在AI服务中调用天气服务：
```typescript
// 在generateReply方法中添加天气查询逻辑
if (userMessage.includes('天气')) {
  const city = userMessage.match(/(北京|上海|广州|深圳|杭州|成都)/)?.[0] || '北京';
  const weather = await this.weatherService.getWeather(city);
  return `亲爱的${userName}，${city}今天的天气是${weather.description}，温度${weather.temperature}°C，湿度${weather.humidity}%，风速${weather.windSpeed}m/s。`;
}
```

## 四、常见问题处理

### 1. 微信登录失败
- 检查 `PADLOCAL_TOKEN` 是否正确
- 确保微信小号未被限制登录
- 尝试重新启动应用并扫码

### 2. AI回复慢
- 检查网络连接
- 尝试切换AI模型（`AI_MODEL`）
- 减少向量数据库的上下文数量

### 3. 依赖安装失败
- 确保Node.js版本正确（18+）
- 尝试使用 `npm install --legacy-peer-deps`
- 检查网络连接

### 4. 消息发送失败
- 检查微信登录状态
- 确保微信小号未被限制发送消息
- 检查日志中的错误信息

## 五、日志查看

- **开发模式**：直接在终端查看日志
- **生产模式**：日志会输出到 `logs/` 目录

## 六、功能扩展建议

1. **微信小程序**：开发微信小程序，提供更丰富的交互界面
2. **情感分析**：集成情感分析API，根据用户情绪调整回复风格
3. **日程管理**：添加日程提醒和管理功能
4. **知识库**：添加自定义知识库，支持特定领域的问答
5. **多语言支持**：支持中英文等多种语言
6. **个性化训练**：根据用户对话历史个性化训练AI模型

## 七、命令参考

| 命令 | 说明 |
|------|------|
| `npm install` | 安装依赖 |
| `npm run start:dev` | 开发模式启动 |
| `npm run build` | 构建生产版本 |
| `npm run start:prod` | 生产模式启动 |
| `npm run lint` | 代码检查 |
| `npm run test` | 运行测试 |

## 八、技术支持

- **项目文档**：查看 `docs/` 目录下的文档
- **日志分析**：检查应用日志
- **社区支持**：Wechaty社区和NestJS社区

## 九、更新日志

- **v1.0.0**：初始版本，支持微信个人小号登录和智能回复
- **v1.1.0**：添加语音和图像支持
- **v1.2.0**：集成向量数据库，提升上下文理解能力

## 十、许可证

MIT License

---

通过以上指南，你可以轻松启动和定制自己的电子女友系统。如果有任何问题，欢迎查阅日志或社区支持。
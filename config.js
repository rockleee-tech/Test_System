// API配置文件
const API_CONFIG = {
    // 开发环境
    development: {
        baseURL: 'http://localhost:3003/api'
    },

    // 生产环境（可以根据需要修改）
    production: {
        baseURL: 'http://localhost:3003/api'
    }
};

// 根据环境选择配置，如果没有设置NODE_ENV则默认为开发环境
const env = typeof process !== 'undefined' && process.env && process.env.NODE_ENV ? process.env.NODE_ENV : 'development';
const config = API_CONFIG[env] || API_CONFIG.development;

// 在浏览器环境中，将API_BASE_URL挂载到window对象上
if (typeof window !== 'undefined') {
    // 动态检测API地址，支持局域网访问
    function detectAPIBaseURL() {
        try {
            // 获取当前页面的协议、主机和端口
            const protocol = window.location.protocol;
            const hostname = window.location.hostname;
            const port = window.location.port;
            
            console.log('🔍 检测访问来源:', { protocol, hostname, port });
            
            // 强制使用3003端口，确保API地址正确
            let apiPort = '3003'; // 始终使用3003端口
            
            // 强制使用HTTP协议，避免HTTPS问题
            const baseURL = `http://${hostname}:${apiPort}/api`;
            
            console.log('🌐 动态设置API地址:', baseURL);
            return baseURL;
        } catch (error) {
            console.error('❌ 动态检测API地址失败:', error);
            // 失败时强制使用3003端口
            const baseURL = `http://localhost:3003/api`;
            return baseURL;
        }
    }
    
    window.API_BASE_URL = detectAPIBaseURL();
    console.log('✅ 最终API地址配置:', window.API_BASE_URL);
} else {
    // 在Node.js环境中导出
    module.exports = {
        API_BASE_URL: config.baseURL
    };
}

// 只在Node.js环境中输出API配置，避免在浏览器环境中产生错误
if (typeof process !== 'undefined' && process.env && process.env.NODE_ENV) {
    console.log('✅ API配置已加载', { env, API_BASE_URL: config.baseURL });
}
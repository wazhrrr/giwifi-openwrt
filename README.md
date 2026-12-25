# giwifi-openwrt
适用openwrt的giwifi认证脚本，通过shell脚本发送登陆请求  
可以通过cron实现自动执行脚本  

## 使用问题
- 如果路由器通过WiFi连接校园网要把脚本第145行的wan改为wwan
   
- 路由器连接 WiFi 可能会反复提示设备绑定限制，无法绑定设备，后面看看能不能用路由器发送绑定请求  
建议购买带有线的校园网

- 触发设备绑定限制用电脑连接路由器网络后登陆一次(用手机登陆路由器会被顶掉)
## 使用方法

安装依赖
```sh
apk update
apk add curl
apk add jsonfilter  #仅用于解析认证结果，不作为前置依赖
```

下载[giwifi-login.sh](https://github.com/wazhrrr/giwifi-openwrt/releases/download/v2.3/giwifi-login.sh)

创建文件夹
```sh
mkdir /home
```

电脑终端使用ssh把脚本上传到路由器
```powershell
scp -O "giwifi-login.sh" root@192.168.1.1:/home/
```
改为可执行权限
```sh
cd /home
chmod 755 giwifi-login.sh
```
运行
```sh
./giwifi-login.sh
```

## 命令
```sh
giwifi-login.sh          # 检测在线状态，掉线则自动登（可以配和cron用）
giwifi-login.sh login    # 强制登录（先登出再登录）
giwifi-login.sh logout   # 登出
giwifi-login.sh probe    # 只抓登录页并打印
giwifi-login.sh diag     # 环境自检
```

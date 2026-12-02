# 备选落点镜像（Hugging Face Spaces / Koyeb / Fly / 任意容器平台）
# Render 用 render.yaml 即可，不需要本文件。
#
# 本地构建验证：
#   docker build -t landing .
#   docker run -p 8443:8443 -e TUNNEL_TOKEN=test landing
#
# HF Spaces 要求监听 7860（Docker Space 默认端口），已按此设置。

FROM python:3.12-slim

WORKDIR /app
COPY . .

ENV PORT=7860 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 7860

# 不设 --token，让脚本从 TUNNEL_TOKEN 环境变量读取，避免令牌落进镜像层。
# 也不写死 --port：Render / Koyeb / Fly 会注入 PORT（Render 默认 10000），
# 写死端口会导致平台健康检查拨不通、服务一直 502。
# 未注入时 ENV PORT=7860 兜底，正好满足 Hugging Face Spaces 的端口要求。
CMD ["python", "-u", "tunnel_server.py", "--listen", "0.0.0.0"]

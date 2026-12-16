FROM python:3.12-slim

# 安装 libvirt 客户端组件 + tzdata（时区支持）
RUN apt-get update && apt-get install -y \
    libvirt-clients \
    tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 安装 Web 服务必需的 Flask 依赖（版本锁定见 requirements.txt）
COPY requirements.txt /app/
RUN pip install --no-cache-dir -i https://mirrors.aliyun.com/pypi/simple/ -r requirements.txt

# 拷贝项目文件
COPY *.py /app/
COPY templates/ /app/templates/
COPY static/ /app/static/

# 暴露 Web 控制页面端口 (8080) 与 RDP 代理端口 (33890)
EXPOSE 8080 33890

# 启动程序
CMD ["python", "app.py"]

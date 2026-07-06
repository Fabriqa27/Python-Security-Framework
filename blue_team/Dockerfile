FROM ubuntu:22.04


ENV DEBIAN_FRONTEND=noninteractive

# Instalamos Python, UFW, iptables y dependencias de red
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    ufw \
    iptables \
    tcpdump \
    iproute2 \
    iputils-ping \
    openssh-server \
    && rm -rf /var/lib/apt/lists/*


WORKDIR /app


COPY requirements.txt .
RUN pip3 install --no-cache-dir -r requirements.txt


COPY . .

CMD ["tail", "-f", "/dev/null"]
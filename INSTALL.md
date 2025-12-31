# Установка и настройка межсетевого экрана

## Требования

### Системные требования
- Debian 11 (Bullseye) или новее
- Ядро Linux >= 5.4
- Go 1.21+
- Python 3.8+
- Не менее 2 ГБ ОЗУ для обработки 1 Гбит/с
- Достаточно места на диске для логов

### Установка зависимостей

```bash
# Обновление системы
sudo apt update && sudo apt upgrade -y

# Установка Go
wget https://golang.org/dl/go1.21.linux-amd64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.21.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
source ~/.bashrc

# Установка Python и pip
sudo apt install -y python3 python3-pip python3-venv

# Установка системных зависимостей для Go
sudo apt install -y build-essential libnetfilter-queue-dev libnfnetlink-dev

# Установка системных зависимостей для Python
sudo apt install -y pkg-config
```

## Компиляция Go-части

```bash
# Перейти в директорию с Go-кодом
cd /workspace/go-fw-engine

# Установка Go-зависимостей
go mod tidy

# Компиляция основного приложения
go build -o firewall-engine main.go

# Установка исполняемого файла
sudo cp firewall-engine /usr/local/bin/
```

## Настройка Python Flask-приложения

```bash
# Перейти в директорию Flask-приложения
cd /workspace/flask-ui

# Создание виртуального окружения
python3 -m venv venv
source venv/bin/activate

# Установка зависимостей
pip install -r requirements.txt
```

## Настройка системы

### Конфигурация ядра для производительности

```bash
# Добавить параметры в /etc/sysctl.conf для оптимизации производительности
sudo tee -a /etc/sysctl.conf << EOF
# Параметры для высокой производительности сетевого стека
net.core.rmem_max = 134217728
net.core.wmem_max = 134217728
net.core.rmem_default = 134217728
net.core.wmem_default = 134217728
net.core.netdev_max_backlog = 5000
net.core.netdev_budget = 600
net.core.somaxconn = 1024
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_sack = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.ip_forward = 1
EOF

# Применить настройки
sudo sysctl -p
```

### Настройка nfqueue

```bash
# Убедиться, что модуль nfnetlink загружен
sudo modprobe nfnetlink
sudo modprobe nfnetlink_queue

# Проверить, что модули загружены
lsmod | grep nfnetlink
```

## Запуск приложения

### Запуск Go-движка

```bash
# Перейти в директорию приложения
cd /workspace/go-fw-engine

# Запуск с конфигурацией
sudo ./firewall-engine --config=/workspace/sample-rules.yaml
```

### Запуск Flask-веб-интерфейса

```bash
# Перейти в директорию Flask-приложения
cd /workspace/flask-ui
source venv/bin/activate

# Установка переменных окружения
export FIREWALL_API_URL='http://localhost:8080/api'
export ADMIN_USER='admin'
export ADMIN_PASS='your_secure_password'
export SECRET_KEY='your_very_secure_secret_key'

# Запуск веб-сервера
python app.py
```

## Настройка автозапуска

### Создание systemd-сервиса для Go-движка

```bash
sudo tee /etc/systemd/system/firewall-engine.service << EOF
[Unit]
Description=Firewall Engine
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/firewall-engine --config=/etc/firewall/rules.yaml
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
```

### Создание systemd-сервиса для Flask-приложения

```bash
sudo tee /etc/systemd/system/firewall-web.service << EOF
[Unit]
Description=Firewall Web Interface
After=network.target

[Service]
Type=simple
User=www-data
WorkingDirectory=/workspace/flask-ui
Environment=PATH=/workspace/flask-ui/venv/bin
Environment=FIREWALL_API_URL=http://localhost:8080/api
Environment=ADMIN_USER=admin
Environment=ADMIN_PASS=your_secure_password
Environment=SECRET_KEY=your_very_secure_secret_key
ExecStart=/workspace/flask-ui/venv/bin/python app.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
```

### Запуск и включение автозапуска

```bash
# Перезагрузка systemd
sudo systemctl daemon-reload

# Запуск сервисов
sudo systemctl start firewall-engine
sudo systemctl start firewall-web

# Включение автозапуска
sudo systemctl enable firewall-engine
sudo systemctl enable firewall-web

# Проверка статуса
sudo systemctl status firewall-engine
sudo systemctl status firewall-web
```

## Настройка правил iptables для направления трафика в nfqueue

```bash
# Направление трафика в nfqueue (очередь 0)
sudo iptables -I FORWARD -j NFQUEUE --queue-num 0
sudo iptables -I INPUT -j NFQUEUE --queue-num 0
sudo iptables -I OUTPUT -j NFQUEUE --queue-num 0

# Для IPv6 (если требуется)
sudo ip6tables -I FORWARD -j NFQUEUE --queue-num 0
sudo ip6tables -I INPUT -j NFQUEUE --queue-num 0
sudo ip6tables -I OUTPUT -j NFQUEUE --queue-num 0
```

## Настройка HTTPS (опционально)

### Генерация самоподписанного сертификата

```bash
# Установка openssl (если не установлен)
sudo apt install -y openssl

# Генерация сертификата
sudo openssl req -x509 -newkey rsa:4096 -keyout /etc/ssl/private/firewall.key -out /etc/ssl/certs/firewall.crt -days 365 -nodes -subj "/C=RU/ST=Moscow/L=Moscow/O=Firewall/OU=IT/CN=firewall.local"
```

### Настройка Flask с SSL

```bash
# В файле app.py изменить запуск на:
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000, ssl_context=('/etc/ssl/certs/firewall.crt', '/etc/ssl/private/firewall.key'))
```

## Проверка производительности

### Тестирование пропускной способности

```bash
# Использование iperf3 для тестирования
# На сервере:
iperf3 -s

# На клиенте:
iperf3 -c <server_ip> -t 60
```

### Мониторинг использования ресурсов

```bash
# Мониторинг CPU и памяти
top -p $(pgrep firewall-engine)

# Мониторинг сетевой активности
iftop -i <interface_name>
```

## Устранение неполадок

### Проверка работы nfqueue

```bash
# Проверка очередей
cat /proc/net/netfilter/nfnetlink_queue

# Проверка правил iptables
sudo iptables -L -v -n
```

### Проверка логов

```bash
# Логи Go-приложения (если настроены)
tail -f /var/log/firewall.log

# Логи systemd-сервисов
sudo journalctl -u firewall-engine -f
sudo journalctl -u firewall-web -f
```
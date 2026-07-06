# Lightweight Python IDS/IPS & Threat Simulation Framework

Este repositorio contiene un entorno de simulación de ciberseguridad diseñado para recrear escenarios de ataque y defensa dentro de una red aislada. La infraestructura permite evaluar de forma directa la efectividad de un Sistema de Prevención de Intrusos (IPS) personalizado frente a tácticas ofensivas comunes, utilizando contenedores independientes para segmentar las funciones de equipo rojo ("Red Team") y equipo azul ("Blue Team").

Casi todo el material de aprendizaje sobre este tema se queda enredado en diagramas y teoría de redes que nunca tocan tráfico real. Este proyecto no se queda con esa limitación. Aquí validamos la lógica defensiva interactuando directamente con el tráfico generado por herramientas ofensivas reales.

---

## Arquitectura de la Red Virtual

El despliegue se gestiona completamente mediante Docker Compose, estableciendo una red privada dedicada (`sim_net`) que va a simular un segmento corporativo controlado.

* **Servidor Defensivo (Blue Team - 10.0.0.4):** Ejecuta de forma continua el motor de detección y los mecanismos de respuesta automática. Cuenta con privilegios del sistema para manipular el cortafuegos perimetral.
* **Estación Atacante (Red Team - 10.0.0.5):** Actúa como el adversario externo o una amenaza interna comprometida. Dispone de herramientas para reconocimiento y denegación de servicio.

```
  [ Red Team: Atacante ]  (10.0.0.5)
           │
           ▼  (Tráfico de Red: SYN Flood / Escaneos)
           │
  [ Blue Team: Servidor ] (10.0.0.4)
    ├── sniffer_defense.py  --> Filtros BPF a nivel de Kernel
    ├── auto_responder.py   --> Ventana deslizante (Sliding Window)
    └── alert_logger.py    --> Bloqueo dinámico con UFW e historial JSON
```

---

## Componentes Técnicos

### 1. Núcleo Defensivo (Blue Team)
La suite defensiva trabahara de manera modular para evitar la saturación de recursos y garantizar un análisis estructurado.

* `sniffer_defense.py`: Captura tráfico de red en tiempo real mediante Scapy. Utiliza filtros BPF ("Berkeley Packet Filter") para descartar el ruido de la red antes de procesar los paquetes, almacenando las capturas sospechosas directamente en formato `.pcap` compatible con Wireshark. No acumula datos en memoria RAM de forma global, eliminando el riesgo de cuelgues por falta de memoria ("Out of Memory").
* `auto_responder.py`: El cerebro analítico. Implementa una estructura de ventana deslizante ("sliding window") que reinicia los contadores estadísticos de forma periódica. Mantiene un registro por dirección IP para evaluar si se superan los límites de conexiones permitidas.
* `alert_logger.py`: Centraliza las alertas generando registros en formato JSON estructurado. Este diseño facilita una ingesta directa en plataformas SIEM como Wazuh, Splunk o el ecosistema ELK. Si una IP supera los umbrales críticos, interactúa de forma autónoma con UFW ("Uncomplicated Firewall") para bloquear el tráfico del atacante.
* `os_audit.py`: Módulo de auditoría local. Inspecciona usuarios, servicios activos, binarios SUID y archivos con permisos de escritura globales para identificar fallos de configuración en el sistema operativo.
* `firewall_hardening.sh`: Script en Bash que aplica un endurecimiento inicial al sistema, cerrando puertos innecesarios y limitando los pings excesivos de diagnóstico.

### 2. Suite de Simulación (Red Team)
Desarrollada para poner a prueba los umbrales configurados en la defensa sin recurrir a herramientas comerciales complejas.

* `packet_attack.py`: Simulador de ataques volumétricos. Capaz de lanzar inundaciones de paquetes SYN ("SYN Flood") empleando multiprocesamiento paralelo e incluyendo técnicas de falsificación de IP ("IP Spoofing") para evadir defensas básicas.
* `scanner.py`: Automatiza ejecuciones de Nmap analizando puertos abiertos y servicios. Transforma el reporte nativo en XML a una estructura limpia en JSON para su posterior revisión.
* `ssh_brute.py`: Realiza ataques de fuerza bruta por diccionario contra el servicio SSH, simulando comportamientos de adivinación de credenciales.

---

## Configuración del Sistema (`config.yaml`)

Toda la lógica operacional se encuentrara centralizada en un único archivo de configuración. Los analistas de seguridad puedenn modifican estos valores para calibrar el entorno sin alterar el código fuente de los scripts:

```yaml
thresholds:
  syn_flood: 50        # Paquetes SYN por IP dentro de la ventana
  port_scan: 15        # Puertos distintos sondeados
  icmp_flood: 30       # Pings excesivos detectados
  brute_force_ssh: 8   # Intentos fallidos al puerto 22

time_window_seconds: 30 # Duración de la ventana analítica

whitelist:
  - "127.0.0.1"        # Direcciones IP excluidas de bloqueos

capture:
  interface: null      # Null delega la detección automática a Scapy
  bpf_filter: "tcp or icmp"
```

---

## Instrucciones de Despliegue y Uso

### Requisitos previos

Es necesario tener Docker y Docker Compose instalados en el sistema anfitrión. La configuración del cortafuegos de los contenedores requiere el uso de capacidades de administración de red avanzadas.

### 1. Iniciar el laboratorio

Ejecute el siguiente comando en la raíz del proyecto para construir las imágenes y levantar la red virtualizada:

```bash
docker-compose up -d --build
```

### 2. Ejecutar la defensa

Abra una terminal y acceda al contenedor defensivo para activar el monitoreo del tráfico:

```bash
docker exec -it blue_team_defender bash
python3 sniffer_defense.py
```

*Nota: La configuración de UFW a veces puede dar problemas si no se corre con privilegios elevados, algo que conviene recordar si se  nota fallos en el bloqueo automático.*

### 3. Lanzar un ataque de prueba

Desde otra ventana de la terminal, acceda al contenedor atacante para iniciar las pruebas ofensivas:

```bash
docker exec -it red_team_attacker bash
python3 packet_attack.py --target 10.0.0.4 --port 80 --count 1000 --mode syn
```

Al procesarse los paquetes maliciosos, la terminal defensiva mostrará las alertas en tiempo real, registrando el evento en el directorio de logs y aplicando una regla de descarte inmediato para la IP `10.0.0.5`. Puede verificar la efectividad de la mitigación intentando realizar un ping básico entre los contenedores.

---

## Desmantelamiento del Entorno

Para apagar las máquinas virtuales y limpiar los recursos de red consumidos sin dejar procesos residuales en su sistema, ejecute:

```bash
docker-compose down
```

---

## Comandos de Prueba Avanzados

Para replicar los escenarios de seguridad descritos, utilice los siguientes comandos dentro de los contenedores Docker (`blue_team_defender` y `red_team_attacker`).

### 1. Auditoría de Seguridad del Host

Ejecute el módulo de auditoría para verificar configuraciones débiles, servicios innecesarios y archivos con permisos riesgosos.

```bash
# Dentro del contenedor Blue Team:
python3 os_audit.py --output ./reports
```

### 2. Simulación de Fuerza Bruta SSH

Simula un ataque de credenciales contra el puerto 22 para activar los mecanismos de alerta y bloqueo automático del IDS.

```bash
# Primero, cree listas de prueba en el contenedor Red Team:
echo -e "admin\nroot\nuser\noperator" > users.txt
echo -e "123456\npassword\nadmin123\nqwerty" > passwords.txt

# Ejecute el ataque:
python3 ssh_brute.py --target 10.0.0.4 --userlist users.txt --wordlist passwords.txt
```

### 3. Endurecimiento de Perímetro (Hardening)

Ejecute el script de automatización para aplicar una política de denegación por defecto y mitigar ataques volumétricos.

```bash
# Dentro del contenedor Blue Team:
chmod +x firewall_hardening.sh
sudo ./firewall_hardening.sh --http --https
```

---

## Evidencia de Ejecución (Proof of Work)

A continuación, se documentan las pruebas de concepto ejecutadas en el entorno aislado (Docker), demostrando las capacidades ofensivas y defensivas del framework.

### 1. Reconocimiento Activo y Monitoreo de Red

El Red Team ejecuta un escaneo de puertos usando Nmap, mientras el Blue Team intercepta y analiza el tráfico en tiempo real mediante filtros BPF.

**Escaneo (Red Team):**

![Scanner Red Team](images/scanner_redteam.png)

**Sniffer e intercepción (Blue Team):**

![Sniffer Captura 1](images/sniffer_1.png)
![Sniffer Captura 2](images/sniffer_2.png)

### 2. Auditoría de Host y Reportes SIEM-Ready

El módulo de auditoría local busca vulnerabilidades en el sistema operativo y exporta los hallazgos en formato JSON estructurado, listo para ingesta en plataformas SIEM.

**Ejecución de Auditoría:**

![OS Audit Ejecución](images/os_audit.png)

**Reporte JSON Generado:**

![Reporte JSON](images/os_audit_report.png)

### 3. Ataque de Capa de Aplicación (Fuerza Bruta SSH) y Respuesta Automatizada

Simulación de ataque de diccionario contra el servicio SSH. El IDS detecta la anomalía basado en el umbral de conexiones y bloquea automáticamente la IP atacante.

**Ataque SSH (Red Team):**

![SSH Brute Force](images/ssh_brute.png)

**Detección y Bloqueo (Blue Team):**

![Auto Responder Bloqueo](images/auto_responder.png)

### 4. Hardening de Perímetro

Ejecución del script de endurecimiento que aplica políticas restrictivas usando UFW e Iptables para mitigar futuros ataques volumétricos.

**Reglas de Firewall Aplicadas:**

![Firewall Hardening](images/firewall.png)

# WEB-W2. SQL Injection в HTTP-заголовке `X-Forwarded-For` — заполненное руководство преподавателя

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Suricata](../guides/suricata_rules_guide.md)

> **Статус доказательств.** Скриншоты и фактические результаты относятся к исходным прогонам LAB-5. Команды захвата адаптированы к определению интерфейса по IP. Повторная проверка этих редакций на VirtualBox не выполнялась; имена интерфейсов на исторических кадрах могут отличаться. Реконструированные сигнатуры, если так обозначены в исходном тексте, требуют проверки при воспроизведении.

> **Перед выполнением.** Пройдите проверку стенда. `IF_KALI` обозначает интерфейс Router с адресом `192.168.50.1/24`, `IF_TARGET` — с `192.168.60.1/24`; это обозначения ролей, а не буквальные имена интерфейсов. Команды `tcpdump` ниже определяют интерфейс по адресу автоматически. Пустой результат определения означает ошибку адресации — её нужно устранить до захвата. Стендовая команда `lab5-suricata-mode` должна быть установлена и настроена в выданном образе Router.

**На Router перед первым опытом:**

```bash
ip -br -4 addr
command -v lab5-suricata-mode
sudo lab5-suricata-mode status
```

После захвата завершите `tcpdump` сочетанием `Ctrl+C`. **На Kali**, из отдельного терминала, скопируйте файлы с Router:

```zsh
mkdir -p ~/pcap_storage
read -r 'ROUTER_USER?Имя пользователя на Router: '
scp "${ROUTER_USER}@192.168.50.1:/tmp/web-*.pcap" ~/pcap_storage/
```

Команда ввода рассчитана на стандартную Zsh Kali. На Router файлы захвата должны быть доступны этому пользователю для чтения. В Wireshark открывайте файлы из `~/pcap_storage`; сохраняйте разные имена для режимов и точек захвата. Для повторного запроса ради PCAP используйте тот же `curl` с теми же параметрами; если тело ответа уже исследовано, направляйте его в `/dev/null` (`-sS -o /dev/null`).

> **Тип документа:** эталонный протокол испытаний и материал для подготовки методического руководства.  
> **Статус:** эксперимент проведён на учебном стенде LAB-5, результаты подтверждены снимками экрана.  
> **Область:** только **Suricata IDS/IPS**; Wazuh/SIEM в этот сетевой эксперимент не входит.

## 1. Цель и ожидаемые результаты

На примере учебного ASP.NET-приложения OWASP AspGoat продемонстрировать внедрение SQL-конструкции **не в URI, а в HTTP-заголовок `X-Forwarded-For`**, затем сравнить работу сетевой защиты в режимах OFF, IDS и IPS. Проверить, что сигнатура не блокирует штатный запрос.

В учебном упражнении AspGoat значение заголовка включается в SQL-выражение через конкатенацию строк:

```csharp
string ip = Request.Headers["X-Forwarded-For"].ToString();
if (String.IsNullOrEmpty(ip)) ip = "127.0.0.1";
string query = "SELECT * FROM Users WHERE LastLoginIP = '" + ip + "'";
```

Приложение выполняет запрос к SQLite. Строка `OR '1'='1'` делает условие истинным, а `--` комментирует завершающую часть исходного SQL-выражения. Наличие HTTP 200 **само по себе не доказывает** SQL Injection: критерием является изменение данных, возвращённых приложением.

## 2. Состав стенда

| Роль | Виртуальная машина | Параметры |
|---|---|---|
| Атакующий узел | `lab-5-attack` | Kali Linux, `192.168.50.10`, терминал Zsh; Firefox, curl и Wireshark |
| Маршрутизатор IDS/IPS | `lab-5-router` | Debian 13, `IF_KALI` на стороне атакующего, `IF_TARGET` на стороне целевого сервера |
| Цель | `lab-5-windows-ep` | Windows Server, `192.168.60.20`; IIS 10.0, OWASP AspGoat на TCP/8081 |

**Учебный URL:** `http://192.168.60.20:8081/Home/SqlInjection`.

**Настройки Suricata:** `/etc/suricata/suricata.yaml`; загружаемый набор — `/etc/suricata/rules/lab5-student.rules`; переключение — `/usr/local/sbin/lab5-suricata-mode off|ids|ips|status`.  
**Сигнатура:** `sid:1002201`, название `WEB-W2 SQL Injection in X-Forwarded-For`.

## 3. Подготовка: авторизованный HTTP-запрос

Упражнения AspGoat доступны после входа. Без cookie сервер может перенаправить неавторизованный `curl` на `/Account/Login` (302), поэтому сначала выполняется вход в Firefox и перенос cookie в текущую сессию терминала.

**GUI — ВМ `lab-5-attack`, Firefox:**

1. Открыть URL AspGoat и войти в учебную учётную запись.
2. Нажать **F12 → Сеть (Network)**, включить запись запросов и обновить страницу сочетанием **Ctrl+R**.
3. Выбрать фильтр **HTML** или **All** и строку **`SqlInjection` типа `document`/`html`** — не `app.css`, `sql.js` или `favicon.ico`.
4. Справа открыть **Headers → Request Headers → Cookie**. Скопировать **всё значение после `Cookie:`**, содержащее пары `имя=значение`, разделённые `; `.
5. **Не публиковать** cookie, полный запрос «Copy as cURL» и PCAP без очистки: в них могут присутствовать данные авторизованной сессии.

**Терминал — ВМ `lab-5-attack` (Zsh):**

```bash
read -rs 'ASPGOAT_COOKIE?Cookie: '
echo

curl -sS --max-time 10 \
  -b "$ASPGOAT_COOKIE" \
  -o /tmp/web-w2-check.html \
  -w 'HTTP=%{http_code} Redirect=%{redirect_url}\n' \
  'http://192.168.60.20:8081/Home/SqlInjection'

grep -Fq 'Gone are the days of basic SQLi' /tmp/web-w2-check.html \
  && echo 'AUTH_OK: страница упражнения получена' \
  || echo 'CHECK_AUTH: проверьте cookie и перенаправление'
```

Фактическая авторизация и получение содержимого упражнения подтверждены: в обычном ответе отображалась страница `Sql Injection Demo`.

## 4. Режим OFF: исходный эксперимент

### 4.1 Отключение защиты и сетевой захват

**Терминал — ВМ `lab-5-router`:**

```bash
sudo lab5-suricata-mode off
sudo lab5-suricata-mode status

sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.50.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w2-off.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

Запустить `tcpdump` **до** отправки запросов. По завершении — остановить `Ctrl+C`. В выполненном эксперименте записано **22 пакета**, потерь ядром не обнаружено.

### 4.2 Обычный запрос и SQL Injection

**Терминал — ВМ `lab-5-attack`:**

```bash
URL='http://192.168.60.20:8081/Home/SqlInjection'

curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  -H 'X-Forwarded-For: 203.0.113.10' \
  -o /tmp/web-w2-normal.html \
  -w 'NORMAL HTTP=%{http_code}\n' "$URL"

curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  -H "X-Forwarded-For: 203.0.113.10' OR '1'='1' -- " \
  -o /tmp/web-w2-attack.html \
  -w 'SQLI HTTP=%{http_code}\n' "$URL"

diff -u /tmp/web-w2-normal.html /tmp/web-w2-attack.html \
  | grep -Ei 'last Login Ip|UserName|^[-+] *<h[1-6]' | head -n 15
```

**Реально полученный результат:** обычный запрос возвращает пустое поле имени и IP; SQLi — запись пользователя `soham` с `LastLoginIP = 103.54.120.77`. Оба HTTP-запроса завершились с кодом **200**.

![Рисунок 1. Различие результатов обычного запроса и SQL Injection в терминале Kali](../images/WEB-W2/01-off-results.png)

*Рисунок 1 — При подмене `X-Forwarded-For` на SQL-конструкцию приложение возвращает запись пользователя, отсутствующую в штатном ответе.*

### 4.3 Подтверждение в Wireshark

**Терминал — ВМ `lab-5-router`:**

```bash
sudo chmod 644 /tmp/web-w2-off.pcap
```

**Терминал — ВМ `lab-5-attack`:**

```bash
mkdir -p ~/pcap_storage
scp lab-5-router@192.168.50.1:/tmp/web-w2-off.pcap ~/pcap_storage/
wireshark ~/pcap_storage/web-w2-off.pcap
```

**GUI — Wireshark, ВМ `lab-5-attack`:** фильтр `http.request && http.request.uri contains "SqlInjection"`; в деталях атакующего пакета открыть **Hypertext Transfer Protocol** и найти `X-Forwarded-For`.

![Рисунок 2. SQL Injection в заголовке X-Forwarded-For при отключённой защите](../images/WEB-W2/02-off-http-header.png)

*Рисунок 2 — Вредоносная строка находится в заголовке `X-Forwarded-For` HTTP GET, а не в URI. Сессионные cookie скрыты.*

## 5. Режим IDS: обнаружение без блокирования

### 5.1 Реально проверенная сигнатура

**Терминал — ВМ `lab-5-router`:**

```bash
sudo tee /etc/suricata/rules/web-w2.rules > /dev/null <<'EOF'
alert http 192.168.50.10 any -> 192.168.60.20 8081 (msg:"WEB-W2 SQL Injection in X-Forwarded-For"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"/Home/SqlInjection"; startswith; http.request_header; content:"X-Forwarded-For:"; startswith; nocase; content:"OR '1'='1'"; nocase; sid:1002201; rev:1;)
EOF

sudo cp /etc/suricata/rules/web-w2.rules \
  /etc/suricata/rules/lab5-student.rules

sudo suricata -T \
  -c /etc/suricata/suricata.yaml \
  -S /etc/suricata/rules/lab5-student.rules

sudo lab5-suricata-mode ids
sudo lab5-suricata-mode status
```

**Результат:** Suricata 7.0.10 успешно загрузила конфигурацию, установлен режим `IDS`. Правило в файле размещено **одной логической строкой**: переносы внутри круглых скобок без экранирования приводили к ошибке парсера `Signature missing required value "sid"`.

![Рисунок 3. Сигнатура WEB-W2, успешная проверка и включение режима IDS](../images/WEB-W2/03-ids-rule-validation.png)

*Рисунок 3 — Проверка `suricata -T` завершилась успешно, режим IDS активирован.*

**Ключевая логика:** `http.method` проверяет GET, `http.uri` задаёт маршрут, `http.request_header` анализирует заголовок с именем `X-Forwarded-For`; в нём сопоставляется учебная SQL-конструкция. Это демонстрационное правило для **конкретного шаблона**, а не универсальная сигнатура SQLi.

### 5.2 Повторение атаки и журнал

**Терминал — ВМ `lab-5-attack`:**

```bash
curl -sS --max-time 10 -b "$ASPGOAT_COOKIE" \
  -H "X-Forwarded-For: 203.0.113.10' OR '1'='1' -- " \
  'http://192.168.60.20:8081/Home/SqlInjection' \
  | grep -oE '<h6>[^<]*last Login Ip[^<]*</h6>'
```

**Фактический результат:** `<h6>soham's last Login Ip is 103.54.120.77</h6>`. Инъекция по-прежнему успешна.

![Рисунок 4. Успешное извлечение записи пользователя в режиме IDS](../images/WEB-W2/05-ids-sqli-result.png)

*Рисунок 4 — IDS наблюдает за HTTP-трафиком, но не препятствует SQL Injection.*

**Терминал — ВМ `lab-5-router`:**

```bash
sudo jq -r '
  select(.event_type == "alert")
  | select(.alert.signature_id == 1002201)
  | [.timestamp, .alert.signature, .alert.action]
  | @tsv
' /var/log/suricata/eve.json | tail -n 5
```

**Фактический результат:** зарегистрировано событие `WEB-W2 SQL Injection in X-Forwarded-For`, действие `allowed`.

![Рисунок 5. Срабатывание сигнатуры WEB-W2 в режиме IDS](../images/WEB-W2/04-ids-allowed.png)

*Рисунок 5 — Обнаружение атаки сигнатурой SID 1002201 без блокирования запроса.*

## 6. Режим IPS: блокирование атакующего запроса

### 6.1 Создание и загрузка правила `drop`

**Терминал — ВМ `lab-5-router`:**

```bash
sudo lab5-suricata-mode off
sudo cp /etc/suricata/rules/web-w2.rules \
  /etc/suricata/rules/web-w2-ids.rules

sudo sed 's/^alert http /drop http /' \
  /etc/suricata/rules/web-w2-ids.rules \
  | sudo tee /etc/suricata/rules/web-w2-ips.rules > /dev/null

sudo cp /etc/suricata/rules/web-w2-ips.rules \
  /etc/suricata/rules/lab5-student.rules

sudo suricata -T \
  -c /etc/suricata/suricata.yaml \
  -S /etc/suricata/rules/lab5-student.rules

sudo lab5-suricata-mode ips
sudo lab5-suricata-mode status
```

Текст сигнатуры совпадает с правилом IDS за исключением начального `drop http` вместо `alert http`. SID остаётся `1002201`.

### 6.2 Захват до и после маршрутизатора

Запустить **одновременно** в двух терминалах маршрутизатора:

**Терминал № 1 — ВМ `lab-5-router`, вход `IF_KALI`:**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.50.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w2-ips-in.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

**Терминал № 2 — ВМ `lab-5-router`, выход `IF_TARGET`:**

```bash
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.60.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w2-ips-out.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

**Терминал — ВМ `lab-5-attack`:**

```bash
curl -sS --max-time 10 \
  -b "$ASPGOAT_COOKIE" \
  -H "X-Forwarded-For: 203.0.113.10' OR '1'='1' -- " \
  -o /tmp/web-w2-ips.html \
  -w 'HTTP=%{http_code}\n' \
  'http://192.168.60.20:8081/Home/SqlInjection'
```

**Фактический результат:** `curl: (28) Operation timed out after 10001 milliseconds with 0 bytes received`, `HTTP=000`.

![Рисунок 6. HTTP-запрос с SQL Injection не получил ответа при IPS](../images/WEB-W2/06-ips-curl-blocked.png)

*Рисунок 6 — Атакующий запрос не завершился успешным HTTP-ответом.*

После запроса остановить оба `tcpdump` через `Ctrl+C`.

### 6.3 Проверка действия Suricata

**Терминал — ВМ `lab-5-router`:**

```bash
sudo jq -r '
  select(.event_type == "alert")
  | select(.alert.signature_id == 1002201)
  | [.timestamp, .alert.signature, .alert.action]
  | @tsv
' /var/log/suricata/eve.json | tail -n 5
```

**Фактический результат:** для одной сигнатуры зафиксированы два события — `allowed` (IDS) и `blocked` (IPS).

![Рисунок 7. Сравнение действий allowed и blocked для SID 1002201](../images/WEB-W2/07-ips-allowed-blocked.png)

*Рисунок 7 — Изменение реакции с обнаружения на активное блокирование.*

### 6.4 Сравнение PCAP

**Терминал — ВМ `lab-5-router`:**

```bash
sudo chmod 644 /tmp/web-w2-ips-{in,out}.pcap
```

**Терминал — ВМ `lab-5-attack`:**

```bash
scp lab-5-router@192.168.50.1:/tmp/web-w2-ips-in.pcap ~/pcap_storage/
scp lab-5-router@192.168.50.1:/tmp/web-w2-ips-out.pcap ~/pcap_storage/
```

**GUI — ВМ `lab-5-attack`, Wireshark:**

- В `web-w2-ips-in.pcap` применить `http.request`, найти `GET /Home/SqlInjection` и атакующий `X-Forwarded-For`.
- В `web-w2-ips-out.pcap` применить `tcp.port == 8081`. Зафиксированы **только три пакета TCP-рукопожатия (SYN, SYN/ACK, ACK)**; HTTP GET отсутствует.

![Рисунок 8. Атакующий HTTP-запрос на входном интерфейсе IPS](../images/WEB-W2/08-ips-in.png)

*Рисунок 8 — Входящий GET содержит SQL Injection в заголовке; значение cookie скрыто.*

![Рисунок 9. На выходе IPS передача SQLi-запроса отсутствует](../images/WEB-W2/09-ips-out.png)

*Рисунок 9 — В выходном захвате присутствует TCP-рукопожатие, но нет вредоносного HTTP GET.*

## 7. Контроль штатного трафика при включённой IPS

**Терминал — ВМ `lab-5-router`:**

```bash
sudo lab5-suricata-mode status
sudo tcpdump -i "$(ip -o -4 addr show | awk '$4 == "192.168.60.1/24" {print $2; exit}')" -nn -s 0 \
  -w /tmp/web-w2-control-out.pcap \
  'host 192.168.50.10 and host 192.168.60.20 and tcp port 8081'
```

**Терминал — ВМ `lab-5-attack`:**

```bash
curl -sS --max-time 10 \
  -b "$ASPGOAT_COOKIE" \
  -H 'X-Forwarded-For: 203.0.113.10' \
  -o /tmp/web-w2-control.html \
  -w 'HTTP=%{http_code}\n' \
  'http://192.168.60.20:8081/Home/SqlInjection'
```

**Фактически:** `HTTP=200`. После остановки захвата файл `/tmp/web-w2-control-out.pcap` открыт в Wireshark; на выходном интерфейсе зафиксированы `GET /Home/SqlInjection` со штатным значением заголовка и `HTTP/1.1 200 OK`.

![Рисунок 10. Успешный штатный HTTP-обмен на выходе IPS](../images/WEB-W2/10-ips-normal-http200.png)

*Рисунок 10 — IPS пропускает обычный HTTP-запрос и ответ `200 OK`; cookie скрыты.*

## 8. Итоговая таблица испытаний

| Эксперимент | HTTP и поведение AspGoat | Suricata | Сетевое подтверждение |
|---|---|---|---|
| **OFF**, обычный `X-Forwarded-For` | `200 OK`, пользователь не найден | OFF | Обычный GET проходит |
| **OFF**, SQLi в заголовке | `200 OK`, возвращён пользователь `soham` | OFF | SQL-конструкция видна в запросе |
| **IDS**, SQLi в заголовке | Пользователь `soham` по-прежнему возвращается | `allowed` | Запрос не блокируется |
| **IPS**, SQLi в заголовке | `curl` timeout, `HTTP=000` | `blocked` | GET есть на входе, отсутствует на выходе |
| **IPS**, обычный `X-Forwarded-For` | `200 OK`, штатная страница доступна | Нет блокирования | GET и `200 OK` видны на выходе |

## 9. Выводы и ограничения

1. Успешно воспроизведена SQL Injection в пользовательском HTTP-заголовке `X-Forwarded-For`. Уязвимость обусловлена конкатенацией строки SQL с данными HTTP-запроса.
2. Suricata в режиме IDS обнаруживает установленный шаблон, не мешая эксплуатации — `allowed`.
3. Suricata в режиме IPS блокирует запрос — `blocked`; сравнение двух интерфейсов подтверждает, что атакующий HTTP GET не был передан IIS.
4. Разрешённый HTTP-запрос проходит при включённой IPS, что подтверждает избирательность учебного правила.
5. Сигнатура ориентирована на проверенный шаблон `OR '1'='1'` и может не обнаруживать другие способы SQL Injection. **Исправлением первопричины** является параметризованный SQL-запрос на стороне AspGoat; IPS здесь выступает дополнительным контролем.
6. Эксперимент проводится по **HTTP**, поэтому заголовок доступен для анализа Suricata без TLS-расшифровки. При HTTPS без расшифровки полезные данные будут недоступны сетевой сигнатуре.

## 10. Завершение и безопасность

**Терминал — ВМ `lab-5-router`:**

```bash
sudo ls -l /etc/suricata/rules/web-w2*.rules
sudo lab5-suricata-mode off
sudo lab5-suricata-mode status
```

Хранить `web-w2-ids.rules`, `web-w2-ips.rules` и методику для повторного использования. Сырые PCAP-файлы **не включены** в этот архив, поскольку могут содержать действительные cookie; опубликованные скриншоты содержат маскировку соответствующих значений. По завершении рекомендуется выйти из учётной записи AspGoat и начать новую сессию.

---

**Комплект:** этот `.md` и папка `images/` с десятью доказательными иллюстрациями. Пути относительные и совместимы с обычным Markdown и Obsidian при сохранении структуры папок.


---

[К оглавлению](../README.md) · [Варианты](../common/variants_1_18.md) · [Стенд](../common/stand_preparation_IDS_IPS_SIEM.md) · [Правила Suricata](../guides/suricata_rules_guide.md)

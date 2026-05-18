# 🔐 PassKeep

**Gestor de contraseñas auto-hosteado** — PHP + SQLite, sin JavaScript.

PassKeep es una aplicación web minimalista y segura para gestionar sus contraseñas. Todo se procesa en el servidor, no se requiere JavaScript. Cada contraseña se cifra individualmente con **AES-256-GCM** antes de almacenarse en SQLite.

---

## ✨ Características

- **🔒 Cifrado AES-256-GCM** — Cada contraseña se cifra individualmente con OpenSSL.
- **🔑 Passphrase maestra única** — Una sola frase de acceso protege todas sus contraseñas.
- **📋 CRUD completo** — Crear, ver, editar y eliminar contraseñas.
- **📤 Exportación cifrada** — Exporta todas las contraseñas a JSON, opcionalmente cifrado con passphrase adicional.
- **📥 Importación segura** — Importa desde archivos JSON de exportación.
- **🔐 Generador de contraseñas** — Contraseñas aleatorias seguras integrado.
- **🌙 Modo oscuro** — Soporte para preferencia del sistema y toggle manual.
- **📱 Responsive** — Diseño adaptable a dispositivos móviles.
- **⚡ Sin JavaScript** — 100% server-rendered, funciona sin JS.
- **🗄️ SQLite** — Base de datos local, sin configuración de servidor.
- **🔄 Sesión segura** — La passphrase solo está en memoria durante la sesión.

---

## 📋 Requisitos

- PHP 8.0 o superior
- Extensiones PHP: `pdo_sqlite`, `openssl`, `mbstring`
- Servidor web (PHP built-in, Apache, Nginx)

---

## 🚀 Instalación

### Opción 1: Servidor PHP integrado (rápido)

```bash
# Clonar o copiar los archivos
cd /ruta/donde/quieras/PassKeep

# Iniciar servidor de desarrollo
php -S localhost:8080 -t public/
```

Abrir `http://localhost:8080` en el navegador.

### Opción 2: Apache

Colocar la carpeta `public/` como DocumentRoot o crear un VirtualHost:

```apache
<VirtualHost *:80>
    DocumentRoot /ruta/a/PassKeep/public
    <Directory /ruta/a/PassKeep/public>
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
```

### Opción 3: Nginx

```nginx
server {
    listen 80;
    server_name passkeep.local;
    root /ruta/a/PassKeep/public;
    index index.php;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        fastcgi_pass unix:/var/run/php/php8.x-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        include fastcgi_params;
    }
}
```

---

## 🛡️ Seguridad

- **Cifrado AES-256-GCM**: Cada contraseña se cifra con una clave derivada de la passphrase maestra mediante PBKDF2 (600,000 iteraciones, SHA-256).
- **Sin almacenamiento de passphrase**: La passphrase maestra NUNCA se guarda. Solo se almacena un hash de verificación (PBKDF2).
- **Clave en sesión**: La clave de descifrado solo existe en la sesión del usuario, nunca en disco.
- **Tags de autenticación GCM**: Cada cifrado incluye un tag de autenticación de 16 bytes que verifica la integridad.
- **CSRF Protection**: Todos los formularios incluyen tokens CSRF.
- **HTTP-only cookies**: Las cookies de sesión tienen flag HttpOnly.

---

## 📁 Estructura del proyecto

```
PassKeep/
├── public/
│   └── index.php          # Punto de entrada único
├── src/
│   ├── Auth.php           # Autenticación y gestión de sesión
│   ├── Crypto.php         # Cifrado AES-256-GCM y PBKDF2
│   ├── Database.php       # Conexión SQLite y CRUD
│   └── Export.php         # Exportación e importación
├── config/
│   └── config.php         # Configuración de la aplicación
├── assets/
│   └── style.css          # Estilos (claro/oscuro, responsive)
├── data/
│   └── passkeep.db        # Base de datos SQLite (se crea sola)
└── README.md
```

---

## ⚙️ Configuración

Editar `config/config.php` para personalizar:

| Constante | Descripción | Default |
|-----------|-------------|---------|
| `DEBUG` | Modo debug (muestra errores) | `false` |
| `DB_PATH` | Ruta de la base de datos | `.../data/passkeep.db` |
| `PBKDF2_ITERATIONS` | Iteraciones de PBKDF2 | `600000` |
| `SESSION_LIFETIME` | Tiempo máximo de inactividad | `1800` (30 min) |

---

## 🔄 Uso

1. **Primer uso**: Se le solicitará crear una passphrase maestra.
2. **Login**: Ingrese su passphrase maestra.
3. **Gestión**: Agregue, vea, edite o elimine contraseñas.
4. **Exportar/Importar**: Respaldos seguros con cifrado opcional.
5. **Cerrar sesión**: La clave se elimina de la memoria.

> ⚠️ **IMPORTANTE**: No hay recuperación de contraseña. Si pierde la passphrase maestra, pierde el acceso a todas sus contraseñas.

---

## 📄 Licencia

MIT License — uso libre y gratuito.

---

## 🤝 Contribuciones

Las contribuciones son bienvenidas. Mantenga el espíritu del proyecto: sin JavaScript, mínimo, seguro.

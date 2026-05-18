<?php
/**
 * PassKeep - Configuración
 * 
 * Configuración central de la aplicación.
 */

// Modo debug (muestra errores en pantalla)
define('DEBUG', false);

// Directorio raíz de la aplicación
define('APP_ROOT', dirname(__DIR__));

// Ruta de la base de datos SQLite
define('DB_PATH', APP_ROOT . '/data/passkeep.db');

// Nombre de la sesión
define('SESSION_NAME', 'passkeep_session');

// Clave para cifrado de sesión (clave derivada de la passphrase)
define('CIPHER', 'aes-256-gcm');

// Etiqueta para derivación de clave PBKDF2
define('PBKDF2_ALGO', 'sha256');
define('PBKDF2_ITERATIONS', 600000);
define('SALT_LENGTH', 32);

// Longitud de la clave de cifrado (32 bytes = 256 bits)
define('KEY_LENGTH', 32);

// Tamaño del tag de autenticación GCM
define('GCM_TAG_LENGTH', 16);

// Límite de tiempo de sesión (30 minutos de inactividad)
define('SESSION_LIFETIME', 1800);

// Nombre de la aplicación
define('APP_NAME', 'PassKeep');

// Versión
define('APP_VERSION', '1.0.0');

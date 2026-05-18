<?php
/**
 * PassKeep - Clase de Base de Datos
 * 
 * Maneja la conexión SQLite y la creación automática de tablas.
 */

class Database {
    private static ?PDO $instance = null;
    
    /**
     * Obtiene la instancia única de PDO (Singleton).
     */
    public static function getInstance(): PDO {
        if (self::$instance === null) {
            $dbDir = dirname(DB_PATH);
            if (!is_dir($dbDir)) {
                mkdir($dbDir, 0700, true);
            }
            
            self::$instance = new PDO('sqlite:' . DB_PATH);
            self::$instance->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            self::$instance->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
            self::$instance->exec('PRAGMA journal_mode=WAL');
            self::$instance->exec('PRAGMA foreign_keys=ON');
        }
        
        return self::$instance;
    }
    
    /**
     * Crea las tablas necesarias si no existen.
     * Se ejecuta automáticamente al primer uso.
     */
    public static function initialize(): void {
        $db = self::getInstance();
        
        // Tabla de metadatos de la aplicación
        $db->exec("
            CREATE TABLE IF NOT EXISTS meta (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        ");
        
        // Tabla de contraseñas
        $db->exec("
            CREATE TABLE IF NOT EXISTS passwords (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL,
                url         TEXT DEFAULT '',
                username    TEXT DEFAULT '',
                password    TEXT NOT NULL,
                notes       TEXT DEFAULT '',
                created_at  TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
            )
        ");
        
        // Tabla para almacenar el hash de verificación de la passphrase maestra
        $db->exec("
            CREATE TABLE IF NOT EXISTS auth (
                id          INTEGER PRIMARY KEY CHECK (id = 1),
                passphrase_hash TEXT NOT NULL,
                created_at  TEXT NOT NULL DEFAULT (datetime('now'))
            )
        ");
        
        // Crear el registro de autenticación si no existe
        $stmt = $db->query("SELECT COUNT(*) as cnt FROM auth");
        if ($stmt->fetch()['cnt'] == 0) {
            $db->exec("INSERT INTO auth (id, passphrase_hash) VALUES (1, '')");
        }
        
        // Registrar versión de esquema
        $stmt = $db->prepare("INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)");
        $stmt->execute(['schema_version', '1']);
    }
    
    /**
     * Verifica si la aplicación ya tiene una passphrase maestra configurada.
     */
    public static function isInitialized(): bool {
        $db = self::getInstance();
        $stmt = $db->query("SELECT passphrase_hash FROM auth WHERE id = 1");
        $row = $stmt->fetch();
        return $row && !empty($row['passphrase_hash']);
    }
    
    /**
     * Verifica si hay contraseñas almacenadas.
     */
    public static function hasPasswords(): bool {
        $db = self::getInstance();
        $stmt = $db->query("SELECT COUNT(*) as cnt FROM passwords");
        return $stmt->fetch()['cnt'] > 0;
    }
    
    /**
     * Obtiene todas las contraseñas (solo metadatos, sin descifrar).
     */
    public static function getAllPasswords(): array {
        $db = self::getInstance();
        $stmt = $db->query("
            SELECT id, name, url, username, created_at, updated_at 
            FROM passwords 
            ORDER BY updated_at DESC
        ");
        return $stmt->fetchAll();
    }
    
    /**
     * Obtiene una contraseña por ID (incluye campo cifrado).
     */
    public static function getPassword(int $id): ?array {
        $db = self::getInstance();
        $stmt = $db->prepare("SELECT * FROM passwords WHERE id = ?");
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        return $row ?: null;
    }
    
    /**
     * Crea una nueva entrada de contraseña.
     */
    public static function createPassword(string $name, string $url, string $username, string $encryptedPassword, string $notes): int {
        $db = self::getInstance();
        $stmt = $db->prepare("
            INSERT INTO passwords (name, url, username, password, notes)
            VALUES (?, ?, ?, ?, ?)
        ");
        $stmt->execute([$name, $url, $username, $encryptedPassword, $notes]);
        return (int)$db->lastInsertId();
    }
    
    /**
     * Actualiza una entrada de contraseña existente.
     */
    public static function updatePassword(int $id, string $name, string $url, string $username, string $encryptedPassword, string $notes): void {
        $db = self::getInstance();
        $stmt = $db->prepare("
            UPDATE passwords 
            SET name = ?, url = ?, username = ?, password = ?, notes = ?, updated_at = datetime('now')
            WHERE id = ?
        ");
        $stmt->execute([$name, $url, $username, $encryptedPassword, $notes, $id]);
    }
    
    /**
     * Elimina una entrada de contraseña.
     */
    public static function deletePassword(int $id): void {
        $db = self::getInstance();
        $stmt = $db->prepare("DELETE FROM passwords WHERE id = ?");
        $stmt->execute([$id]);
    }
    
    /**
     * Exporta todas las contraseñas (incluyendo datos cifrados).
     */
    public static function exportAll(): array {
        $db = self::getInstance();
        $stmt = $db->query("SELECT * FROM passwords ORDER BY id");
        return $stmt->fetchAll();
    }
    
    /**
     * Elimina todas las contraseñas (para importación).
     */
    public static function deleteAllPasswords(): void {
        $db = self::getInstance();
        $db->exec("DELETE FROM passwords");
    }
}

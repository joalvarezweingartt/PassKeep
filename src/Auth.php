<?php
/**
 * PassKeep - Clase de Autenticación
 * 
 * Maneja la sesión y verificación de la passphrase maestra.
 */

class Auth {
    
    /**
     * Inicia la sesión si no está iniciada.
     */
    public static function startSession(): void {
        if (session_status() === PHP_SESSION_NONE) {
            session_name(SESSION_NAME);
            session_set_cookie_params([
                'lifetime' => 0,
                'path' => '/',
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
            session_start();
        }
    }
    
    /**
     * Verifica si el usuario está autenticado (tiene sesión activa con passphrase).
     */
    public static function isAuthenticated(): bool {
        self::startSession();
        
        if (!isset($_SESSION['authenticated']) || $_SESSION['authenticated'] !== true) {
            return false;
        }
        
        // Verificar tiempo de inactividad
        if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
            self::logout();
            return false;
        }
        
        // Actualizar tiempo de actividad
        $_SESSION['last_activity'] = time();
        
        return true;
    }
    
    /**
     * Obtiene la clave de cifrado desde la sesión.
     */
    public static function getEncryptionKey(): ?string {
        self::startSession();
        return $_SESSION['encryption_key'] ?? null;
    }
    
    /**
     * Autentica al usuario con la passphrase maestra.
     * 
     * @param string $passphrase La passphrase maestra.
     * @return array{success: bool, message: string, needs_setup: bool}
     */
    public static function login(string $passphrase): array {
        self::startSession();
        
        try {
            Database::initialize();
            
            if (Database::isInitialized()) {
                // Verificar passphrase contra hash almacenado
                $db = Database::getInstance();
                $stmt = $db->query("SELECT passphrase_hash FROM auth WHERE id = 1");
                $row = $stmt->fetch();
                
                if (!Crypto::verifyPassphrase($passphrase, $row['passphrase_hash'])) {
                    return [
                        'success' => false,
                        'message' => 'Passphrase incorrecta.',
                        'needs_setup' => false,
                    ];
                }
            } else {
                // Primera vez: guardar hash de la passphrase maestra
                $hash = Crypto::hashPassphrase($passphrase);
                $db = Database::getInstance();
                $stmt = $db->prepare("UPDATE auth SET passphrase_hash = ? WHERE id = 1");
                $stmt->execute([$hash]);
            }
            
            // Derivar clave de cifrado a partir de la passphrase
            $db = Database::getInstance();
            $stmt = $db->query("SELECT value FROM meta WHERE key = 'salt'");
            $row = $stmt->fetch();
            
            if ($row) {
                // Usar salt existente
                $keyData = Crypto::deriveKey($passphrase, $row['value']);
            } else {
                // Generar nuevo salt y guardarlo
                $keyData = Crypto::deriveKey($passphrase);
                $stmt = $db->prepare("INSERT INTO meta (key, value) VALUES ('salt', ?)");
                $stmt->execute([$keyData['salt']]);
            }
            
            // Guardar en sesión
            $_SESSION['authenticated'] = true;
            $_SESSION['encryption_key'] = $keyData['key'];
            $_SESSION['last_activity'] = time();
            
            return [
                'success' => true,
                'message' => 'Sesión iniciada correctamente.',
                'needs_setup' => false,
            ];
            
        } catch (Exception $e) {
            return [
                'success' => false,
                'message' => 'Error: ' . $e->getMessage(),
                'needs_setup' => false,
            ];
        }
    }
    
    /**
     * Cierra la sesión.
     */
    public static function logout(): void {
        self::startSession();
        $_SESSION = [];
        
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000,
                $params['path'], $params['domain'],
                $params['secure'], $params['httponly']
            );
        }
        
        session_destroy();
    }
    
    /**
     * Obtiene un token CSRF para formularios.
     */
    public static function getCsrfToken(): string {
        self::startSession();
        if (!isset($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['csrf_token'];
    }
    
    /**
     * Verifica un token CSRF.
     */
    public static function verifyCsrfToken(string $token): bool {
        self::startSession();
        if (!isset($_SESSION['csrf_token'])) {
            return false;
        }
        return hash_equals($_SESSION['csrf_token'], $token);
    }
}

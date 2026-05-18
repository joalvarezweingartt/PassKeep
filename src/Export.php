<?php
/**
 * PassKeep - Clase de Exportación/Importación
 * 
 * Exporta e importa todas las contraseñas en formato JSON cifrado.
 */

class Export {
    
    /**
     * Exporta todas las contraseñas a un archivo JSON cifrado.
     * 
     * @param string $key Clave de cifrado.
     * @param string $exportPassphrase Passphrase opcional para cifrar el export.
     * @return array{data: string, filename: string} Datos cifrados y nombre de archivo.
     */
    public static function export(string $key, ?string $exportPassphrase = null): array {
        try {
            $passwords = Database::exportAll();
            
            $data = [
                'exported_at' => date('Y-m-d H:i:s'),
                'app' => APP_NAME,
                'version' => APP_VERSION,
                'passwords' => [],
            ];
            
            foreach ($passwords as $pw) {
                $data['passwords'][] = [
                    'id' => $pw['id'],
                    'name' => $pw['name'],
                    'url' => $pw['url'],
                    'username' => $pw['username'],
                    'password' => $pw['password'], // Ya cifrado
                    'notes' => $pw['notes'],
                    'created_at' => $pw['created_at'],
                    'updated_at' => $pw['updated_at'],
                ];
            }
            
            $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
            
            // Si se proporciona una passphrase de exportación, cifrar el JSON
            if ($exportPassphrase !== null && $exportPassphrase !== '') {
                $exportKey = Crypto::deriveKey($exportPassphrase);
                $encrypted = Crypto::encrypt($json, $exportKey['key']);
                $finalData = json_encode([
                    'encrypted' => true,
                    'salt' => $exportKey['salt'],
                    'data' => $encrypted,
                ], JSON_PRETTY_PRINT);
            } else {
                $finalData = $json;
            }
            
            $filename = 'passkeep_export_' . date('Y-m-d_His') . '.json';
            
            return [
                'data' => $finalData,
                'filename' => $filename,
            ];
            
        } catch (Exception $e) {
            throw new RuntimeException('Error al exportar: ' . $e->getMessage());
        }
    }
    
    /**
     * Importa contraseñas desde un archivo JSON.
     * 
     * @param string $fileContent Contenido del archivo JSON.
     * @param string $key Clave de cifrado actual.
     * @param string|null $exportPassphrase Passphrase para descifrar el export (si aplica).
     * @return array{success: bool, message: string, count: int}
     */
    public static function import(string $fileContent, string $key, ?string $exportPassphrase = null): array {
        try {
            $data = json_decode($fileContent, true);
            
            if ($data === null) {
                return [
                    'success' => false,
                    'message' => 'El archivo no contiene JSON válido.',
                    'count' => 0,
                ];
            }
            
            // Si está cifrado con passphrase de exportación
            if (isset($data['encrypted']) && $data['encrypted'] === true) {
                if ($exportPassphrase === null || $exportPassphrase === '') {
                    return [
                        'success' => false,
                        'message' => 'Este archivo está cifrado. Proporcione la passphrase de exportación.',
                        'count' => 0,
                    ];
                }
                
                $exportKey = Crypto::deriveKey($exportPassphrase, $data['salt']);
                $decryptedJson = Crypto::decrypt($data['data'], $exportKey['key']);
                
                if ($decryptedJson === false) {
                    return [
                        'success' => false,
                        'message' => 'Passphrase de exportación incorrecta o datos corruptos.',
                        'count' => 0,
                    ];
                }
                
                $data = json_decode($decryptedJson, true);
                if ($data === null) {
                    return [
                        'success' => false,
                        'message' => 'Error al descifrar: datos JSON inválidos.',
                        'count' => 0,
                    ];
                }
            }
            
            if (!isset($data['passwords']) || !is_array($data['passwords'])) {
                return [
                    'success' => false,
                    'message' => 'Formato de archivo inválido: no se encontraron contraseñas.',
                    'count' => 0,
                ];
            }
            
            $count = 0;
            $db = Database::getInstance();
            
            // Usar transacción para importación masiva
            $db->beginTransaction();
            
            try {
                foreach ($data['passwords'] as $pw) {
                    $name = $pw['name'] ?? 'Sin nombre';
                    $url = $pw['url'] ?? '';
                    $username = $pw['username'] ?? '';
                    $encryptedPassword = $pw['password'] ?? '';
                    $notes = $pw['notes'] ?? '';
                    
                    // Si la contraseña está en texto plano, cifrarla
                    if (!empty($encryptedPassword) && !str_contains($encryptedPassword, ':')) {
                        $encryptedPassword = Crypto::encrypt($encryptedPassword, $key);
                    }
                    
                    Database::createPassword($name, $url, $username, $encryptedPassword, $notes);
                    $count++;
                }
                
                $db->commit();
            } catch (Exception $e) {
                $db->rollBack();
                return [
                    'success' => false,
                    'message' => 'Error durante la importación: ' . $e->getMessage(),
                    'count' => 0,
                ];
            }
            
            return [
                'success' => true,
                'message' => "Se importaron {$count} contraseñas correctamente.",
                'count' => $count,
            ];
            
        } catch (Exception $e) {
            return [
                'success' => false,
                'message' => 'Error al importar: ' . $e->getMessage(),
                'count' => 0,
            ];
        }
    }
}

<?php
header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

// Handle OPTIONS request for CORS
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// Create images directory if it doesn't exist
$uploadDir = __DIR__ . '/../images/';
if (!file_exists($uploadDir)) {
    mkdir($uploadDir, 0777, true);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_FILES['file'])) {
        http_response_code(400);
        echo json_encode(['error' => 'No file uploaded']);
        exit();
    }

    $file = $_FILES['file'];
    
    if ($file['error'] !== UPLOAD_ERR_OK) {
        http_response_code(500);
        echo json_encode(['error' => 'Upload failed with error code: ' . $file['error']]);
        exit();
    }

    // WEAK SECURITY LAYER 1: Content-Type validation (easily bypassed)
    // Only checks the Content-Type header sent by the client
    $allowedMimeTypes = ['image/jpeg', 'image/jpg', 'image/png', 'image/gif', 'image/webp'];
    $uploadedMimeType = $file['type']; // This comes from the client and can be spoofed!
    
    if (!in_array(strtolower($uploadedMimeType), $allowedMimeTypes)) {
        http_response_code(400);
        echo json_encode([
            'error' => 'Invalid file type. Only images are allowed.',
            'received_type' => $uploadedMimeType,
            'allowed_types' => $allowedMimeTypes,
            'bypass_hint' => 'Content-Type header is set by the client and can be manipulated in Burp Suite!'
        ]);
        exit();
    }

    $filename = basename($file['name']);
    $targetPath = $uploadDir . $filename;

    // VULNERABILITY: File is saved BEFORE scanning with ClamAV
    // This creates the RACE CONDITION WINDOW
    if (move_uploaded_file($file['tmp_name'], $targetPath)) {
        $protocol = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? 'https' : 'http';
        $host = $_SERVER['HTTP_HOST'];
        $publicUrl = $protocol . '://' . $host . '/images/' . $filename;
        
        // === RACE CONDITION WINDOW STARTS HERE ===
        // File exists on disk and is publicly accessible
        // Attacker can execute it before ClamAV scan completes
        
        $startTime = microtime(true);
        
        // Scan with REAL ClamAV antivirus
        $escapedPath = escapeshellarg($targetPath);
        
        // Check if ClamAV is available and working
        $clamavAvailable = false;
        exec("which clamdscan 2>&1", $output, $returnCode);
        if ($returnCode === 0) {
            $clamavAvailable = true;
        }
        
        $scanOutput = '';
        $isMalicious = false;
        $virusName = '';
        
        if ($clamavAvailable) {
            // Try ClamAV with timeout to prevent memory issues
            $scanCommand = "timeout 10 clamdscan --fdpass --no-summary " . $escapedPath . " 2>&1";
            $scanOutput = shell_exec($scanCommand);
            
            // Parse ClamAV output
            if ($scanOutput && preg_match('/: (.+?) FOUND/', $scanOutput, $matches)) {
                $isMalicious = true;
                $virusName = $matches[1];
            }
            
            // If ClamAV was killed (OOM), fall back to pattern matching
            if (strpos($scanOutput, 'Killed') !== false || empty($scanOutput)) {
                $scanOutput = "ClamAV killed (low memory), using fallback pattern detection\n";
                $clamavAvailable = false;
            }
        }
        
        // Fallback: Simple pattern matching (lightweight alternative)
        if (!$clamavAvailable || !$isMalicious) {
            $fileContent = file_get_contents($targetPath);
            $maliciousPatterns = [
                'system(' => 'PHP.Webshell.System',
                'exec(' => 'PHP.Webshell.Exec',
                'shell_exec(' => 'PHP.Webshell.ShellExec',
                'passthru(' => 'PHP.Webshell.Passthru',
                'eval(' => 'PHP.Webshell.Eval',
                '<?php' => 'PHP.Script.Detected',
                'base64_decode' => 'PHP.Obfuscation.Base64'
            ];
            
            foreach ($maliciousPatterns as $pattern => $malwareName) {
                if (stripos($fileContent, $pattern) !== false) {
                    $isMalicious = true;
                    $virusName = $malwareName . ' (Pattern Match)';
                    $scanOutput .= "Pattern detection: " . $malwareName . " FOUND\n";
                    break;
                }
            }
        }
        
        $scanTime = microtime(true) - $startTime;
        
        // === RACE CONDITION WINDOW ENDS HERE ===
        
        if ($isMalicious) {
            // Delete malicious file
            unlink($targetPath);
            
            http_response_code(403);
            echo json_encode([
                'error' => 'Malicious file detected and removed',
                'filename' => $filename,
                'virus_name' => $virusName,
                'scan_time' => round($scanTime, 3) . 's',
                'race_window' => 'File was accessible for ' . round($scanTime, 3) . ' seconds before deletion',
                'vulnerability' => 'RACE CONDITION: File could be executed during scan time!',
                'scan_method' => $clamavAvailable ? 'ClamAV' : 'Pattern Matching',
                'scan_output' => trim($scanOutput)
            ]);
        } else {
            http_response_code(201);
            echo json_encode([
                'success' => true,
                'message' => 'File uploaded successfully and passed security scan',
                'filename' => $filename,
                'url' => $publicUrl,
                'size' => $file['size'],
                'scan_time' => round($scanTime, 3) . 's',
                'scan_method' => $clamavAvailable ? 'ClamAV' : 'Pattern Matching',
                'scan_output' => trim($scanOutput)
            ]);
        }
    } else {
        http_response_code(500);
        echo json_encode(['error' => 'Failed to save file']);
    }
    
} else {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
}

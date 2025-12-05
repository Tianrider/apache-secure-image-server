<?php
header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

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

    // Server-side validation using magic bytes (finfo)
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $realMimeType = $finfo->file($file['tmp_name']);
    
    $allowedMimeTypes = [
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
        'image/gif'  => 'gif',
    ];
    
    if (!array_key_exists($realMimeType, $allowedMimeTypes)) {
        http_response_code(400);
        echo json_encode([
            'error' => 'File type validation failed. Detected: ' . $realMimeType,
            'allowed_types' => array_keys($allowedMimeTypes),
        ]);
        exit();
    }

    $filename = basename($file['name']);
    $targetPath = $uploadDir . $filename;

    if (move_uploaded_file($file['tmp_name'], $targetPath)) {
        $protocol = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? 'https' : 'http';
        $host = $_SERVER['HTTP_HOST'];
        $publicUrl = $protocol . '://' . $host . '/images/' . $filename;
        
        // Scan with ClamAV 
        $escapedPath = escapeshellarg($targetPath);
        // Use clamdscan for faster scanning (requires clamav-daemon running)
        $scanCommand = "clamdscan --fdpass --no-summary " . $escapedPath . " 2>&1";
        $scanOutput = shell_exec($scanCommand);

        $isMalicious = false;
        $virusName = '';
        
        if ($scanOutput) {
            if (preg_match('/: (.+?) FOUND/', $scanOutput, $matches)) {
                $isMalicious = true;
                $virusName = $matches[1];
            }
        }

        if ($isMalicious) {
            // Delete the malicious file
            unlink($targetPath);
            http_response_code(400);
            echo json_encode([
                'error' => 'File is malicious and has been deleted',
                'virus_name' => $virusName,
                'clamav_scan' => $scanOutput
            ]);
            exit();
        } else {
            http_response_code(201);
            echo json_encode([
                'success' => true,
                'message' => 'File uploaded successfully',
                'filename' => $filename,
                'url' => $publicUrl,
                'size' => $file['size'],
                'clamav_scan' => $scanOutput
            ]);
        }
    } else {
        http_response_code(500);
        echo json_encode(['error' => 'Failed to save file']);
    }
    
} elseif ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $files = array_diff(scandir($uploadDir), array('.', '..'));
    $fileList = [];
    
    foreach ($files as $file) {
        $filePath = $uploadDir . $file;
        if (is_file($filePath)) {
            $protocol = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? 'https' : 'http';
            $host = $_SERVER['HTTP_HOST'];
            $fileList[] = [
                'filename' => $file,
                'url' => $protocol . '://' . $host . '/images/' . $file,
                'size' => filesize($filePath)
            ];
        }
    }
    
    echo json_encode([
        'success' => true,
        'files' => $fileList,
        'count' => count($fileList)
    ]);
    
} else {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
}

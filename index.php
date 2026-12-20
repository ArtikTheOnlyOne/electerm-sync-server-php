<?php
    const ALLOWED_METHODS = array("GET", "POST", "PUT");

    const CONFIG_PATH = "/path/to/config.json";

    const TIMESTAMP_MARGIN = 16;

    header("Content-Type: application/json");

    class HTTPError extends Exception {}

    try {
        if (file_exists(CONFIG_PATH)) {
            $json = file_get_contents(CONFIG_PATH);
            $json_data = json_decode($json, true);

            if ($json_data === null) {
                throw new HTTPError("Failed to read data from the config file (" . (string)json_last_error() . ")", 422);
            }
        }
        else {
            throw new HTTPError("Missing config file", 500);
        }
    }
    catch (Throwable $error) {
        http_response_code(500);
        $result["status"] = "error";
        $result["message"] = "Server configuration error";
        error_log("Error loading config - " . $error->getMessage());
        echo(json_encode($result));
        exit;
    }

    $result = array();

    function validate_jwt_token($token, $secret) {
        if (!is_string($secret) || $secret === "") {
            error_log("JWT secret is missing or empty");
            throw new HTTPError("Server configuration error", 500);
        }

        if (!str_starts_with($token, "Bearer ")) {
            throw new HTTPError("Missing or invalid token", 422);
        }

        $token = substr($token, strlen("Bearer "));

        $parts = explode(".", $token);

        if (count($parts) !== 3) {
            throw new HTTPError("Invalid token", 422);
        }

        $header = json_decode(base64_decode(strtr($parts[0], '-_', '+/'), true), true);
        $payload = json_decode(base64_decode(strtr($parts[1], '-_', '+/'), true), true);
        $signature = base64_decode(strtr($parts[2], '-_', '+/'), true);

        if ($signature === false || !is_array($header) || !is_array($payload) || ($header["alg"] ?? null) !== "HS256" || !is_string($payload["id"] ?? null)) {
            throw new HTTPError("Invalid token", 422);
        }

        $hmac = hash_hmac("sha256", $parts[0] . '.' . $parts[1], $secret, true);

        if (!hash_equals($hmac, $signature)) {
            throw new HTTPError("Invalid token", 422);
        }

        if (array_key_exists("exp", $payload)) {
            if (is_int($payload["exp"]) || is_float($payload["exp"])) {
                if ($payload["exp"] < time() - TIMESTAMP_MARGIN) {
                    throw new HTTPError("Token expired", 422);
                }
            }
            else {
                throw new HTTPError("Invalid token", 422);
            }
        }

        if (array_key_exists("iat", $payload)) {
            if (is_int($payload["iat"]) || is_float($payload["iat"])) {
                if ($payload["iat"] > time() + TIMESTAMP_MARGIN) {
                    throw new HTTPError("Invalid token", 422);
                }
            }
            else {
                throw new HTTPError("Invalid token", 422);
            }
        }

        return $payload["id"];
    }

    $headers = getallheaders();

    try {
        if (in_array($_SERVER["REQUEST_METHOD"], ALLOWED_METHODS)) {
            $authorization = $_SERVER["HTTP_AUTHORIZATION"] ?? $headers["Authorization"] ?? "";
            $secret = $json_data["secret"] ?? "";

            $id = validate_jwt_token($authorization, $secret);

            // TODO
        }
        else {
            header("Allow: GET, PUT, POST");
            throw new HTTPError("Unsupported method!", 405);
        }
    }
    catch (HTTPError $error) {
        http_response_code($error->getCode());
        $result["status"] = "error";
        $result["message"] = $error->getMessage();
        echo(json_encode($result));
    }
?>
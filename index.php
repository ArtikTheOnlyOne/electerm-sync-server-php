<?php
    const ALLOWED_METHODS = array("GET", "POST", "PUT");

    const CONFIG_PATH = "/path/to/config.json";

    const TIMESTAMP_MARGIN = 16;

    header("Content-Type: application/json");

    if (file_exists(CONFIG_PATH)) {
        $json = file_get_contents(CONFIG_PATH);
        $json_data = json_decode($json, true);

        if ($json_data === null) {
            http_response_code(500);
            $result["status"] = "error";
            $result["message"] = "Failed to read data from the config file (" . (string)json_last_error() . ")";
            echo(json_encode($result));
        }
    }
    else {
        http_response_code(500);
        $result["status"] = "error";
        $result["message"] = "Missing config file";
        echo(json_encode($result));
    }

    $result = array();

    function is_jwt_token_valid($token, $secret) {
        if (!is_string($secret) || $secret === "") {
            return false;
        }

        if (!str_starts_with($token, "Bearer ")) {
            return false;
        }

        $token = substr($token, strlen("Bearer "));

        $parts = explode(".", $token);

        if (count($parts) !== 3) {
            return false;
        }

        $header = json_decode(base64_decode(strtr($parts[0], '-_', '+/'), true), true);
        $payload = json_decode(base64_decode(strtr($parts[1], '-_', '+/'), true), true);
        $signature = base64_decode(strtr($parts[2], '-_', '+/'), true);

        if ($signature === false) {
            return false;
        }

        if (!is_array($header) || !is_array($payload)) {
            return false;
        }

        if (($header["alg"] ?? null) !== "HS256") {
            return false;
        }

        if (!array_key_exists("id", $payload) || !is_string($payload["id"])) {
            return false;
        }

        $hmac = hash_hmac("sha256", $parts[0] . '.' . $parts[1], $secret, true);

        if (!hash_equals($hmac, $signature)) {
            return false;
        }

        if (array_key_exists("exp", $payload)) {
            if (is_int($payload["exp"]) || is_float($payload["exp"])) {
                if ($payload["exp"] < time() - TIMESTAMP_MARGIN) {
                    return false;
                }
            }
            else {
                return false;
            }
        }

        if (array_key_exists("iat", $payload)) {
            if (is_int($payload["iat"]) || is_float($payload["iat"])) {
                if ($payload["iat"] > time() + TIMESTAMP_MARGIN) {
                    return false;
                }
            }
            else {
                return false;
            }
        }

        return true;
    }

    $headers = getallheaders();

    if (in_array($_SERVER["REQUEST_METHOD"], ALLOWED_METHODS)) {
        if (is_jwt_token_valid($_SERVER["HTTP_AUTHORIZATION"] ?? $headers["Authorization"] ?? "", $json_data["secret"])) {
            // TODO
        }
        else {
            http_response_code(422);
            $result["status"] = "error";
            $result["message"] = "Missing or invalid token";
            echo(json_encode($result));
        }
    }
    else {
        http_response_code(405);
        $result["status"] = "error";
        $result["message"] = "Unsupported method!";
        header("Allow: GET, PUT, POST");
        echo(json_encode($result));
    }
?>
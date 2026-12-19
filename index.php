<?php
    const ALLOWED_METHODS = array("GET", "POST", "PUT");

    $result = array();

    function is_jwt_token_valid($token) {
        // TODO
    }

    $headers = getallheaders();

    if (in_array($_SERVER["REQUEST_METHOD"], ALLOWED_METHODS)) {
        if (is_jwt_token_valid($_SERVER["HTTP_AUTHORIZATION"] ?? $headers["Authorization"] ?? "")) {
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
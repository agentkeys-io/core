const RESERVED_HEADERS = new Set(["authorization", "host", "x-target-url", "x-target-method"]);

export function injectCredential(
  headers: Record<string, string>,
  targetUrl: string,
  credentialType: string,
  credentialValue: string
): { headers: Record<string, string>; targetUrl: string } {
  switch (credentialType) {
    case "API_KEY":
    case "OAUTH":
    case "SESSION": {
      headers["Authorization"] = `Bearer ${credentialValue}`;
      return { headers, targetUrl };
    }

    case "BASIC_AUTH": {
      const { username, password } = parseJSON<{ username: string; password: string }>(
        credentialValue,
        "BASIC_AUTH"
      );
      const encoded = Buffer.from(`${username}:${password}`).toString("base64");
      headers["Authorization"] = `Basic ${encoded}`;
      return { headers, targetUrl };
    }

    case "CUSTOM_HEADER": {
      const entries = parseJSON<{ name: string; value: string }[]>(
        credentialValue,
        "CUSTOM_HEADER"
      );
      for (const entry of entries) {
        if (!RESERVED_HEADERS.has(entry.name.toLowerCase())) {
          headers[entry.name] = entry.value;
        }
      }
      return { headers, targetUrl };
    }

    case "QUERY_PARAM": {
      const params = parseJSON<{ name: string; value: string }[]>(
        credentialValue,
        "QUERY_PARAM"
      );
      const url = new URL(targetUrl);
      for (const param of params) {
        url.searchParams.set(param.name, param.value);
      }
      return { headers, targetUrl: url.toString() };
    }

    case "COOKIE": {
      const cookies = parseJSON<{ name: string; value: string }[]>(
        credentialValue,
        "COOKIE"
      );
      const cookieStr = cookies.map((c) => `${c.name}=${c.value}`).join("; ");
      headers["Cookie"] = cookieStr;
      return { headers, targetUrl };
    }

    default: {
      headers["Authorization"] = `Bearer ${credentialValue}`;
      return { headers, targetUrl };
    }
  }
}

function parseJSON<T>(value: string, typeName: string): T {
  try {
    return JSON.parse(value) as T;
  } catch {
    throw new Error(`Failed to parse stored credential for type ${typeName}. The credential data may be corrupted.`);
  }
}

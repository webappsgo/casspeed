package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

type orderedJSONField struct {
	name  string
	value any
}

type orderedJSONObject []orderedJSONField

type apiResponseBuffer struct {
	http.ResponseWriter
	body      bytes.Buffer
	status    int
	committed bool
}

func (s *Server) apiTextMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAPIRequestPath(r.URL.Path, s.Config.APIBasePath()) {
			next.ServeHTTP(w, r)
			return
		}
		addVary(w.Header(), "Accept")
		addVary(w.Header(), "User-Agent")

		request := r
		textRequested := apiTextRequested(r)
		txtPath := strings.HasSuffix(r.URL.Path, ".txt")
		if txtPath {
			request = r.Clone(r.Context())
			urlCopy := *r.URL
			urlCopy.Path = strings.TrimSuffix(urlCopy.Path, ".txt")
			urlCopy.RawPath = ""
			request.URL = &urlCopy
			request.Header = r.Header.Clone()
			textRequested = true
		} else if textRequested {
			request = r.Clone(r.Context())
			request.Header = r.Header.Clone()
		}
		if textRequested {
			request.Header.Set("Accept", "text/plain")
		}

		if !textRequested {
			next.ServeHTTP(w, request)
			return
		}
		if !txtPath {
			if route, ok := s.matchRegisteredRoute(request.Method, request.URL.Path); ok && route.Binary != "" {
				next.ServeHTTP(w, request)
				return
			}
		}
		if txtPath {
			if route, ok := s.matchRegisteredRoute(request.Method, request.URL.Path); ok && route.Binary != "" {
				writeAPITextError(w, request, http.StatusNotFound, "NOT_FOUND")
				return
			}
		}

		buffer := &apiResponseBuffer{ResponseWriter: w}
		next.ServeHTTP(buffer, request)
		if buffer.committed {
			return
		}
		status := buffer.status
		if status == 0 {
			status = http.StatusOK
		}
		contentType := strings.ToLower(w.Header().Get("Content-Type"))
		if status >= 400 && !isJSONContentType(contentType) && !isAPIHealthPath(request.URL.Path, s.Config.APIBasePath()) {
			writeAPITextError(w, request, status, "")
			return
		}
		if !isJSONContentType(contentType) {
			if txtPath && status >= 200 && status < 300 && (!isAPIHealthPath(request.URL.Path, s.Config.APIBasePath()) || !strings.HasPrefix(contentType, "text/plain")) {
				writeAPITextError(w, request, http.StatusNotFound, "NOT_FOUND")
				return
			}
			w.WriteHeader(status)
			_, _ = w.Write(buffer.body.Bytes())
			return
		}

		route, _ := s.matchRegisteredRoute(request.Method, request.URL.Path)
		var textBody []byte
		if isAPIHealthPath(request.URL.Path, s.Config.APIBasePath()) {
			textBody = serializeAPIHealthResponse(buffer.body.Bytes(), status)
		} else {
			textBody = serializeAPIResponse(buffer.body.Bytes(), status, request.Method, route.Primary, route.Message, route.Response)
		}
		for name := range w.Header() {
			if strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Content-Encoding") {
				w.Header().Del(name)
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(textBody)
	})
}

func isAPIRequestPath(path, base string) bool {
	return strings.HasPrefix(path, "/api/") || path == base || strings.HasPrefix(path, base+"/")
}

func isAPIHealthPath(path, base string) bool {
	return path == base+"/server/healthz" || path == "/api/healthz"
}

func apiTextRequested(r *http.Request) bool {
	accept := strings.TrimSpace(r.Header.Get("Accept"))
	if acceptsAPIContentType(accept, "application/json") {
		return false
	}
	if acceptsAPIContentType(accept, "text/plain") {
		return true
	}
	userAgent := strings.ToLower(r.UserAgent())
	if isTextBrowserUserAgent(userAgent) {
		return true
	}
	if strings.HasPrefix(userAgent, "casspeed-cli/") {
		return false
	}
	return isHTTPToolUserAgent(userAgent)
}

func acceptsAPIContentType(accept, wanted string) bool {
	return acceptedAPIQuality(accept, wanted) > 0
}

func acceptedAPIQuality(accept, wanted string) float64 {
	best := 0.0
	for _, entry := range strings.Split(accept, ",") {
		mediaType, parameters, err := mime.ParseMediaType(strings.TrimSpace(entry))
		if err != nil || mediaType != wanted {
			continue
		}
		quality, hasQuality := parameters["q"]
		if !hasQuality {
			best = 1
			continue
		}
		if !validAPIQuality(quality) {
			continue
		}
		value, _ := strconv.ParseFloat(quality, 64)
		if value > best {
			best = value
		}
	}
	return best
}

func validAPIQuality(value string) bool {
	if value == "0" || value == "1" {
		return true
	}
	if strings.HasPrefix(value, "0.") && len(value) >= 3 && len(value) <= 5 {
		for _, digit := range value[2:] {
			if digit < '0' || digit > '9' {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(value, "1.") && len(value) >= 3 && len(value) <= 5 {
		for _, digit := range value[2:] {
			if digit != '0' {
				return false
			}
		}
		return true
	}
	return false
}

func isTextBrowserUserAgent(userAgent string) bool {
	userAgent = strings.ToLower(userAgent)
	for _, browser := range []string{"lynx/", "w3m/", "links ", "links/", "elinks/", "browsh/", "carbonyl/", "netsurf"} {
		if strings.Contains(userAgent, browser) {
			return true
		}
	}
	return false
}

func isHTTPToolUserAgent(userAgent string) bool {
	if userAgent == "" {
		return false
	}
	for _, tool := range []string{
		"curl/", "wget/", "httpie/", "xh/", "hurl/", "libcurl/", "python-requests/", "python-urllib/", "python-httpx/", "aiohttp/", "urllib3/",
		"go-http-client/", "go-resty/", "fasthttp", "reqwest/", "ureq/", "hyper/", "axios/", "node-fetch/", "undici", "superagent/", "deno/", "bun/",
		"okhttp/", "apache-httpclient/", "java/", "guzzlehttp/", "libwww-perl/", "lwp-trivial/", "faraday", "dart/", "windowspowershell/", "postmanruntime/", "insomnia/", "bruno-runtime/", "k6/",
	} {
		if strings.Contains(userAgent, tool) {
			return true
		}
	}
	return false
}

func isJSONContentType(contentType string) bool {
	return strings.Contains(contentType, "application/json") || strings.Contains(contentType, "+json")
}

func addVary(header http.Header, name string) {
	for _, value := range header.Values("Vary") {
		for _, existing := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(existing), name) || strings.TrimSpace(existing) == "*" {
				return
			}
		}
	}
	header.Add("Vary", name)
}

func (w *apiResponseBuffer) WriteHeader(status int) {
	if w.committed {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.status == 0 {
		w.status = status
	}
}

func (w *apiResponseBuffer) Write(data []byte) (int, error) {
	if w.committed {
		return w.ResponseWriter.Write(data)
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(data)
}

func (w *apiResponseBuffer) commit() {
	if w.committed {
		return
	}
	w.committed = true
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.ResponseWriter.WriteHeader(w.status)
	_, _ = w.ResponseWriter.Write(w.body.Bytes())
	w.body.Reset()
}

func (w *apiResponseBuffer) Flush() {
	w.commit()
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *apiResponseBuffer) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer does not support hijacking")
	}
	w.committed = true
	w.body.Reset()
	return hijacker.Hijack()
}

func (w *apiResponseBuffer) Push(target string, options *http.PushOptions) error {
	pusher, ok := w.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (w *apiResponseBuffer) ReadFrom(reader io.Reader) (int64, error) {
	if w.committed {
		if readerFrom, ok := w.ResponseWriter.(io.ReaderFrom); ok {
			return readerFrom.ReadFrom(reader)
		}
		return io.Copy(w.ResponseWriter, reader)
	}
	return io.Copy(&w.body, reader)
}

func (w *apiResponseBuffer) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func serializeAPIResponse(data []byte, status int, method, primary, message string, responseModels ...any) []byte {
	if strings.TrimSpace(string(data)) == "" {
		if status >= 400 {
			return formatTextError(status, "", "")
		}
		if message == "" {
			message = defaultResponseMessage(method, status)
		}
		return ensureOneNewline("OK: " + message)
	}
	value, err := decodeOrderedJSON(data)
	if err != nil {
		if status >= 400 {
			return formatTextError(status, "", strings.TrimSpace(string(data)))
		}
		return ensureOneNewline(strings.TrimSpace(string(data)))
	}
	if status >= 400 {
		code, detail := responseErrorFields(value)
		return formatTextError(status, code, detail)
	}
	if len(responseModels) > 0 {
		value = orderAPIResponseByModel(value, reflect.TypeOf(responseModels[0]))
	}
	if object, ok := value.(orderedJSONObject); ok {
		if primary != "" {
			if scalar, found := orderedObjectValue(object, primary); found {
				if text, valid := textScalar(scalar); valid {
					return ensureOneNewline(text)
				}
			}
		}
		if message == "" {
			message = defaultResponseMessage(method, status)
		}
		if responseMessage, ok := orderedObjectValue(object, "message"); ok {
			if text, valid := textScalar(responseMessage); valid && text != "" {
				message = text
			}
		}
		var lines []string
		for _, field := range object {
			if field.name == "message" {
				continue
			}
			appendTextFields(&lines, field.name, field.value)
		}
		output := "OK: " + message
		if len(lines) > 0 {
			output += "\n" + strings.Join(lines, "\n")
		}
		return ensureOneNewline(output)
	}
	if list, ok := value.([]any); ok {
		return serializeAPIList(list)
	}
	if message == "" {
		message = defaultResponseMessage(method, status)
	}
	if scalar, ok := textScalar(value); ok {
		return ensureOneNewline("OK: " + message + "\nvalue: " + scalar)
	}
	return ensureOneNewline("OK: " + message)
}

func orderAPIResponseByModel(value any, modelType reflect.Type) any {
	for modelType != nil && modelType.Kind() == reflect.Pointer {
		modelType = modelType.Elem()
	}
	if modelType == nil {
		return value
	}
	if modelType.Kind() == reflect.Interface {
		modelType = reflect.TypeOf(map[string]any{})
	}
	switch typed := value.(type) {
	case orderedJSONObject:
		values := make(map[string]any, len(typed))
		for _, field := range typed {
			values[field.name] = field.value
		}
		ordered := make(orderedJSONObject, 0, len(typed))
		appendField := func(name string, fieldType reflect.Type) {
			fieldValue, exists := values[name]
			if !exists {
				return
			}
			ordered = append(ordered, orderedJSONField{name: name, value: orderAPIResponseByModel(fieldValue, fieldType)})
			delete(values, name)
		}
		switch modelType.Kind() {
		case reflect.Struct:
			for index := 0; index < modelType.NumField(); index++ {
				field := modelType.Field(index)
				if field.PkgPath != "" {
					continue
				}
				name := strings.Split(field.Tag.Get("json"), ",")[0]
				if name == "-" {
					continue
				}
				if name == "" {
					name = field.Name
				}
				appendField(name, field.Type)
			}
		case reflect.Map:
			keys := make([]string, 0, len(values))
			for name := range values {
				keys = append(keys, name)
			}
			sort.Strings(keys)
			for _, name := range keys {
				appendField(name, modelType.Elem())
			}
		}
		extra := make([]string, 0, len(values))
		for name := range values {
			extra = append(extra, name)
		}
		sort.Strings(extra)
		for _, name := range extra {
			ordered = append(ordered, orderedJSONField{name: name, value: values[name]})
		}
		return ordered
	case []any:
		if modelType.Kind() != reflect.Slice && modelType.Kind() != reflect.Array {
			return typed
		}
		ordered := make([]any, len(typed))
		for index, item := range typed {
			ordered[index] = orderAPIResponseByModel(item, modelType.Elem())
		}
		return ordered
	default:
		return value
	}
}

func serializeAPIHealthResponse(data []byte, status int) []byte {
	value, err := decodeOrderedJSON(data)
	if err != nil {
		return serializeAPIResponse(data, status, http.MethodGet, "", "")
	}
	object, ok := value.(orderedJSONObject)
	if !ok {
		return serializeAPIResponse(data, status, http.MethodGet, "", "")
	}
	lines := make([]string, 0, len(object))
	for _, field := range object {
		if field.name == "features" {
			appendHealthFeatureFields(&lines, field.value)
			continue
		}
		appendTextFields(&lines, field.name, field.value)
	}
	return ensureOneNewline(strings.Join(lines, "\n"))
}

func appendHealthFeatureFields(lines *[]string, value any) {
	features, ok := value.(orderedJSONObject)
	if !ok {
		appendTextFields(lines, "features", value)
		return
	}
	for _, feature := range features {
		object, ok := feature.value.(orderedJSONObject)
		if !ok {
			*lines = append(*lines, "features."+feature.name+": "+textValue(feature.value))
			continue
		}
		status, _ := orderedObjectValue(object, "status")
		parts := []string{"features." + feature.name + ": " + textValue(status)}
		hostname := ""
		var details []string
		for _, field := range object {
			switch field.name {
			case "status", "enabled", "running":
				continue
			case "hostname":
				hostname = textValue(field.value)
			default:
				details = append(details, field.name+"="+textValue(field.value))
			}
		}
		if hostname != "" {
			parts = append(parts, hostname)
		}
		parts = append(parts, details...)
		*lines = append(*lines, strings.Join(parts, " "))
	}
}

func serializeAPIList(values []any) []byte {
	if len(values) == 0 {
		return []byte("OK: 0 items found\n")
	}
	if _, objects := values[0].(orderedJSONObject); !objects {
		lines := make([]string, len(values))
		for index, value := range values {
			lines[index] = textValue(value)
		}
		return ensureOneNewline(fmt.Sprintf("OK: %d items found\n%s", len(values), strings.Join(lines, "\n")))
	}
	objects := make([]string, 0, len(values))
	for _, value := range values {
		object, ok := value.(orderedJSONObject)
		if !ok {
			continue
		}
		var fields []string
		for _, field := range object {
			appendTextFields(&fields, field.name, field.value)
		}
		objects = append(objects, strings.Join(fields, "\n"))
	}
	return ensureOneNewline(fmt.Sprintf("OK: %d items found\n%s", len(values), strings.Join(objects, "\n\n")))
}

func appendTextFields(lines *[]string, prefix string, value any) {
	switch value := value.(type) {
	case orderedJSONObject:
		for _, field := range value {
			appendTextFields(lines, prefix+"."+field.name, field.value)
		}
	case []any:
		if len(value) == 0 {
			*lines = append(*lines, prefix+": ")
			return
		}
		if _, nestedObject := value[0].(orderedJSONObject); nestedObject {
			for index, item := range value {
				appendTextFields(lines, fmt.Sprintf("%s[%d]", prefix, index), item)
			}
			return
		}
		items := make([]string, len(value))
		for index, item := range value {
			items[index] = textValue(item)
		}
		*lines = append(*lines, prefix+": "+strings.Join(items, ", "))
	default:
		*lines = append(*lines, prefix+": "+textValue(value))
	}
}

func decodeOrderedJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := readOrderedJSONValue(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("multiple JSON values in response")
		}
		return nil, err
	}
	return value, nil
}

func readOrderedJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return token, nil
	}
	switch delimiter {
	case '{':
		object := make(orderedJSONObject, 0)
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("JSON object key is not a string")
			}
			value, err := readOrderedJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			object = append(object, orderedJSONField{name: key, value: value})
		}
		_, err = decoder.Token()
		return object, err
	case '[':
		values := make([]any, 0)
		for decoder.More() {
			value, err := readOrderedJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		_, err = decoder.Token()
		return values, err
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
}

func orderedObjectValue(object orderedJSONObject, name string) (any, bool) {
	for _, field := range object {
		if field.name == name {
			return field.value, true
		}
	}
	return nil, false
}

func responseErrorFields(value any) (string, string) {
	object, ok := value.(orderedJSONObject)
	if !ok {
		return "", textValue(value)
	}
	code, _ := orderedObjectValue(object, "error")
	if code == nil {
		code, _ = orderedObjectValue(object, "code")
	}
	message, _ := orderedObjectValue(object, "message")
	return textValue(code), textValue(message)
}

func formatTextError(status int, code, message string) []byte {
	if code == "" || code == "<nil>" {
		code = http.StatusText(status)
		code = strings.ToUpper(strings.ReplaceAll(code, " ", "_"))
	}
	if message == "" || message == "<nil>" {
		message = http.StatusText(status)
	}
	return ensureOneNewline(fmt.Sprintf("ERROR: %s: %s", code, message))
}

func writeAPITextError(w http.ResponseWriter, r *http.Request, status int, code string) {
	if code == "" {
		code = strings.ToUpper(strings.ReplaceAll(http.StatusText(status), " ", "_"))
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(formatTextError(status, code, localizedHTTPMessage(r, status)))
}

func defaultResponseMessage(method string, status int) string {
	switch method {
	case http.MethodGet, http.MethodHead:
		return "Retrieved successfully"
	case http.MethodPost:
		if status == http.StatusCreated {
			return "Created successfully"
		}
		return "OK"
	case http.MethodPut, http.MethodPatch:
		return "Updated successfully"
	case http.MethodDelete:
		return "Deleted successfully"
	default:
		return "OK"
	}
}

func textScalar(value any) (string, bool) {
	switch value := value.(type) {
	case string:
		return value, true
	case json.Number:
		return value.String(), true
	case bool:
		return strconv.FormatBool(value), true
	default:
		return "", false
	}
}

func textValue(value any) string {
	if text, ok := textScalar(value); ok {
		return text
	}
	if value == nil {
		return ""
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}

func ensureOneNewline(value string) []byte {
	return []byte(strings.TrimRight(value, "\n") + "\n")
}

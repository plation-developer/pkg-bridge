/*
 * json.c -- minimal JSON parser (objects, arrays, strings incl. escapes,
 *           numbers, literals) sufficient for the AUR RPC API.
 */
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>

#include "pkgbridge.h"

typedef struct {
	const char *p, *end;
	int depth;
} jparser;

#define J_MAX_DEPTH 64

static jval *jparse_value(jparser *ps);

static void skip_ws(jparser *ps)
{
	while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' ||
	       *ps->p == '\n' || *ps->p == '\r'))
		ps->p++;
}

static jval *jnew(jtype t)
{
	jval *v = xmalloc(sizeof(jval));
	memset(v, 0, sizeof(*v));
	v->t = t;
	return v;
}

void json_free(jval *v)
{
	if (!v) return;
	for (size_t i = 0; i < v->n; i++) {
		if (v->t == J_OBJ) free(v->keys[i]);
		json_free(v->items ? v->items[i] : NULL);
	}
	free(v->keys);
	free(v->items);
	free(v->str);
	free(v);
}

static void jattach(jval *parent, char *key, jval *child)
{
	parent->items = xrealloc(parent->items, (parent->n + 1) * sizeof(jval *));
	if (parent->t == J_OBJ) {
		parent->keys = xrealloc(parent->keys, (parent->n + 1) * sizeof(char *));
		parent->keys[parent->n] = key;
	}
	parent->items[parent->n] = child;
	parent->n++;
}

static void utf8_emit(sbuf *out, unsigned long cp)
{
	if (cp < 0x80) {
		sb_addch(out, (char)cp);
	} else if (cp < 0x800) {
		sb_addch(out, (char)(0xC0 | (cp >> 6)));
		sb_addch(out, (char)(0x80 | (cp & 0x3F)));
	} else if (cp < 0x10000) {
		sb_addch(out, (char)(0xE0 | (cp >> 12)));
		sb_addch(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
		sb_addch(out, (char)(0x80 | (cp & 0x3F)));
	} else {
		sb_addch(out, (char)(0xF0 | (cp >> 18)));
		sb_addch(out, (char)(0x80 | ((cp >> 12) & 0x3F)));
		sb_addch(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
		sb_addch(out, (char)(0x80 | (cp & 0x3F)));
	}
}

static int parse_hex4(const char *p, unsigned long *out)
{
	unsigned long v = 0;
	for (int i = 0; i < 4; i++) {
		char c = p[i];
		v <<= 4;
		if (c >= '0' && c <= '9') v |= (unsigned long)(c - '0');
		else if (c >= 'a' && c <= 'f') v |= (unsigned long)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F') v |= (unsigned long)(c - 'A' + 10);
		else return -1;
	}
	*out = v;
	return 0;
}

static char *jparse_string_raw(jparser *ps)
{
	sbuf out;

	if (ps->p >= ps->end || *ps->p != '"') return NULL;
	ps->p++;

	sb_init(&out);
	while (ps->p < ps->end) {
		char c = *ps->p;
		if (c == '"') {
			ps->p++;
			sb_addch(&out, '\0');
			return sb_steal(&out);
		}
		if ((unsigned char)c < 0x20) goto fail;
		if (c == '\\') {
			ps->p++;
			if (ps->p >= ps->end) goto fail;
			switch (*ps->p) {
			case '"':  sb_addch(&out, '"');  break;
			case '\\': sb_addch(&out, '\\'); break;
			case '/':  sb_addch(&out, '/');  break;
			case 'b':  sb_addch(&out, '\b'); break;
			case 'f':  sb_addch(&out, '\f'); break;
			case 'n':  sb_addch(&out, '\n'); break;
			case 'r':  sb_addch(&out, '\r'); break;
			case 't':  sb_addch(&out, '\t'); break;
			case 'u': {
				unsigned long cp;
				if (ps->end - ps->p < 5 || parse_hex4(ps->p + 1, &cp) != 0) goto fail;
				ps->p += 4;
				/* surrogate pair */
				if (cp >= 0xD800 && cp <= 0xDBFF && ps->end - ps->p >= 7 &&
				    ps->p[1] == '\\' && ps->p[2] == 'u') {
					unsigned long lo;
					if (parse_hex4(ps->p + 3, &lo) == 0 &&
					    lo >= 0xDC00 && lo <= 0xDFFF) {
						cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
						ps->p += 6;
					}
				}
				utf8_emit(&out, cp);
				break;
			}
			default: goto fail;
			}
			ps->p++;
			continue;
		}
		sb_addch(&out, c);
		ps->p++;
	}
fail:
	sb_free(&out);
	return NULL;
}

static jval *jparse_value(jparser *ps)
{
	jval *v;

	if (++ps->depth > J_MAX_DEPTH) { ps->depth--; return NULL; }
	skip_ws(ps);
	if (ps->p >= ps->end) { ps->depth--; return NULL; }

	switch (*ps->p) {
	case '{': {
		ps->p++;
		v = jnew(J_OBJ);
		skip_ws(ps);
		if (ps->p < ps->end && *ps->p == '}') { ps->p++; break; }
		for (;;) {
			char *key;
			jval *child;
			skip_ws(ps);
			key = jparse_string_raw(ps);
			if (!key) { json_free(v); v = NULL; goto done; }
			skip_ws(ps);
			if (ps->p >= ps->end || *ps->p != ':') { free(key); json_free(v); v = NULL; goto done; }
			ps->p++;
			child = jparse_value(ps);
			if (!child) { free(key); json_free(v); v = NULL; goto done; }
			jattach(v, key, child);
			skip_ws(ps);
			if (ps->p < ps->end && *ps->p == ',') { ps->p++; continue; }
			if (ps->p < ps->end && *ps->p == '}') { ps->p++; break; }
			json_free(v); v = NULL; goto done;
		}
		break;
	}
	case '[': {
		ps->p++;
		v = jnew(J_ARR);
		skip_ws(ps);
		if (ps->p < ps->end && *ps->p == ']') { ps->p++; break; }
		for (;;) {
			jval *child = jparse_value(ps);
			if (!child) { json_free(v); v = NULL; goto done; }
			jattach(v, NULL, child);
			skip_ws(ps);
			if (ps->p < ps->end && *ps->p == ',') { ps->p++; continue; }
			if (ps->p < ps->end && *ps->p == ']') { ps->p++; break; }
			json_free(v); v = NULL; goto done;
		}
		break;
	}
	case '"': {
		char *s = jparse_string_raw(ps);
		if (!s) { v = NULL; goto done; }
		v = jnew(J_STR);
		v->str = s;
		break;
	}
	case 't':
		if (ps->end - ps->p >= 4 && strncmp(ps->p, "true", 4) == 0) {
			ps->p += 4; v = jnew(J_BOOL); v->b = true;
		} else v = NULL;
		break;
	case 'f':
		if (ps->end - ps->p >= 5 && strncmp(ps->p, "false", 5) == 0) {
			ps->p += 5; v = jnew(J_BOOL); v->b = false;
		} else v = NULL;
		break;
	case 'n':
		if (ps->end - ps->p >= 4 && strncmp(ps->p, "null", 4) == 0) {
			ps->p += 4; v = jnew(J_NULL);
		} else v = NULL;
		break;
	default: {
		char *endp = NULL;
		double d = strtod(ps->p, &endp);
		if (endp == ps->p || endp > ps->end) { v = NULL; goto done; }
		ps->p = endp;
		v = jnew(J_NUM);
		v->num = d;
		break;
	}
	}
done:
	ps->depth--;
	return v;
}

jval *json_parse(const char *text, size_t len)
{
	jparser ps;
	jval *v;

	if (!text) return NULL;
	ps.p = text;
	ps.end = text + len;
	ps.depth = 0;
	v = jparse_value(&ps);
	if (!v) return NULL;
	skip_ws(&ps);
	if (ps.p != ps.end) {
		json_free(v);
		return NULL;
	}
	return v;
}

jval *json_get(const jval *obj, const char *key)
{
	if (!obj || obj->t != J_OBJ) return NULL;
	for (size_t i = 0; i < obj->n; i++)
		if (strcmp(obj->keys[i], key) == 0) return obj->items[i];
	return NULL;
}

const char *json_str(const jval *v, const char *def)
{
	return (v && v->t == J_STR) ? v->str : def;
}

void json_str_array(const jval *v, strlist *out)
{
	if (!v || v->t != J_ARR) return;
	for (size_t i = 0; i < v->n; i++)
		if (v->items[i]->t == J_STR)
			sl_push(out, v->items[i]->str);
}

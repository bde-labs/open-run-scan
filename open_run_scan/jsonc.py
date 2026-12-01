import json


def parse_jsonc(text: str) -> object:
    result = []
    i = 0
    string = False
    while i < len(text):
        char = text[i]
        if string:
            result.append(char)
            if char == '\\' and i + 1 < len(text):
                i += 1
                result.append(text[i])
            elif char == '"':
                string = False
        elif char == '"':
            string = True
            result.append(char)
        elif text[i:i + 2] == '//':
            i += 2
            while i < len(text) and text[i] != '\n':
                i += 1
            continue
        elif text[i:i + 2] == '/*':
            end = text.find('*/', i + 2)
            if end < 0:
                raise ValueError('unterminated comment')
            result.append(' ')
            i = end + 2
            continue
        else:
            result.append(char)
        i += 1
    text = ''.join(result)
    result = []
    i = 0
    string = False
    while i < len(text):
        char = text[i]
        if string:
            result.append(char)
            if char == '\\' and i + 1 < len(text):
                i += 1
                result.append(text[i])
            elif char == '"':
                string = False
        elif char == '"':
            string = True
            result.append(char)
        elif char == ',':
            j = i + 1
            while j < len(text) and text[j] in ' \t\r\n':
                j += 1
            if j == len(text) or text[j] not in '}]':
                result.append(char)
        else:
            result.append(char)
        i += 1
    return json.loads(''.join(result))

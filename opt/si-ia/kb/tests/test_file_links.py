import importlib.util
import unittest

spec = importlib.util.spec_from_file_location('file_links', '/opt/si-ia/kb/si_filtre_liens_fichiers.py')
links = importlib.util.module_from_spec(spec)
spec.loader.exec_module(links)
FID = 'b18d3371-3c36-447e-8a0b-928b7ef85349'
BAD = 'https://api.example.com/v1/files/' + FID + '/content'
GOOD = '/api/v1/files/' + FID + '/content'


class FileLinks(unittest.TestCase):
    def test_known_attachment_becomes_local(self):
        message = {'role': 'assistant', 'content': '![Image](' + BAD + ')'}
        links.repair_message(message, {FID})
        self.assertEqual(message['content'], '![Image](' + GOOD + ')')

    def test_unknown_file_and_other_links_remain_unchanged(self):
        message = {'role': 'assistant', 'content': BAD + ' https://example.org/article'}
        links.repair_message(message, set())
        self.assertEqual(message['content'], BAD + ' https://example.org/article')

    def test_user_message_is_unchanged(self):
        message = {'role': 'user', 'content': BAD}
        links.repair_message(message, {FID})
        self.assertEqual(message['content'], BAD)

    def test_structured_answer_changes_but_tool_record_does_not(self):
        message = {'role': 'assistant', 'content': BAD, 'output': [
            {'type': 'message', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': BAD}]},
            {'type': 'function_call_output', 'output': BAD}]}
        links.repair_message(message, {FID})
        self.assertEqual(message['output'][0]['content'][0]['text'], GOOD)
        self.assertEqual(message['output'][1]['output'], BAD)


if __name__ == '__main__':
    unittest.main()

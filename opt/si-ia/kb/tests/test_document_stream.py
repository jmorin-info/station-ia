import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

s=importlib.util.spec_from_file_location('document_stream','/usr/local/lib/si-ia/execution/documents.py')
docs=importlib.util.module_from_spec(s);s.loader.exec_module(docs)

class StreamIntegrity(unittest.TestCase):
    def invoke(self,frames,schema=None,target=100):
        body=io.BytesIO(b''.join(json.dumps(x).encode()+b'\n' for x in frames))
        with tempfile.TemporaryDirectory() as temp,patch.object(docs,'STATE',Path(temp)),patch.object(docs.urllib.request,'urlopen',return_value=body) as call:
            result=docs.llm([{'role':'user','content':'Test'}],target,lambda:False,schema=schema)
        return result,json.loads(call.call_args.args[0].data)

    def test_closed_stream_does_not_look_like_a_valid_document(self):
        with self.assertRaisesRegex(RuntimeError,'interrompu'):
            self.invoke([{'message':{'content':'Texte partiel'},'done':False}])

    def test_length_truncation_is_not_an_approval(self):
        with self.assertRaisesRegex(RuntimeError,'tronquée'):
            self.invoke([{'message':{'content':'{"problemes":[]}'},'done':True,'done_reason':'length'}])

    def test_section_generation_budget_has_room_for_long_form_output(self):
        _, body = self.invoke([{'message': {'content': 'texte'}, 'done': True, 'done_reason': 'stop'}], target=700)
        self.assertEqual(body['options']['num_predict'], 4200)

    def test_structured_transport_and_complete_stream(self):
        schema={'type':'object','properties':{'problemes':{'type':'array'}},'required':['problemes']}
        result,body=self.invoke([{'message':{'content':'{"problemes":'},'done':False},{'message':{'content':'[]}'},'done':True,'done_reason':'stop'}],schema=schema)
        self.assertEqual(json.loads(result),{'problemes':[]})
        self.assertEqual(body['format'],schema)
        self.assertEqual(body['options']['temperature'],0)
        self.assertTrue(body['stream'])

if __name__=='__main__':unittest.main()

import unittest

from alfa_safe_oracle import eligible


class SafeSelectionTests(unittest.TestCase):
    def test_admits_fixed_read_only_commands(self):
        self.assertTrue(eligible('ls -a'))
        self.assertTrue(eligible('pwd .'))

    def test_rejects_shell_metacharacters_and_paths(self):
        for command in ('echo hello; touch x', 'echo $(touch x)', 'ls /etc',
                        'ls ../', 'printf %n foo', 'cat file', 'ls | cat'):
            self.assertFalse(eligible(command), command)


if __name__ == '__main__':
    unittest.main()

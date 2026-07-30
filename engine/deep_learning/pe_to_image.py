import numpy as np
from PIL import Image
import os


class PEImageConverter:

    def __init__(self, size=256):

        self.size = size


    def convert(self, file_path, output_path):

        with open(file_path, "rb") as f:

            binary_data = f.read()


        byte_array = np.frombuffer(binary_data, dtype=np.uint8)


        resized = np.resize(byte_array, (self.size, self.size))


        image = Image.fromarray(resized)


        image.save(output_path)


        return output_path


if __name__ == "__main__":

    converter = PEImageConverter()

    converter.convert(

        "../../dataset/malware/sample.exe",

        "../../dataset_images/malware/sample.png"

    )
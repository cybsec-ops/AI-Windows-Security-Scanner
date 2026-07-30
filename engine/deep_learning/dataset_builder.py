import os
from pe_to_image import PEImageConverter


converter = PEImageConverter()


def build_dataset(input_folder, output_folder):

    for file in os.listdir(input_folder):

        input_path = os.path.join(input_folder, file)

        output_file = file + ".png"

        output_path = os.path.join(output_folder, output_file)

        try:

            converter.convert(input_path, output_path)

            print("converted:", file)

        except:

            pass


if __name__ == "__main__":

    build_dataset(

        "../../dataset/malware",

        "../../dataset_images/malware"

    )

    build_dataset(

        "../../dataset/benign",

        "../../dataset_images/benign"

    )